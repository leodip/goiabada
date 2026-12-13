package rememberedbrowser

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/audit"
	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

type recordedAuditEvent struct {
	event   string
	details map[string]interface{}
}

type auditRecorder struct {
	events []recordedAuditEvent
}

func (r *auditRecorder) Log(_ context.Context, auditEvent string, details map[string]interface{}) {
	copied := make(map[string]interface{}, len(details))
	for k, v := range details {
		copied[k] = v
	}
	r.events = append(r.events, recordedAuditEvent{event: auditEvent, details: copied})
}

func assertNoForbiddenBrowserIdentifiers(t *testing.T, events []recordedAuditEvent, sentinels ...string) {
	t.Helper()
	forbiddenKeys := []string{
		"management_id",
		"managementId",
		"browser_name",
		"browserName",
		"browser_os",
		"browserOS",
		"session_identifier",
		"sessionIdentifier",
		"user_session_id",
		"user_agent",
		"userAgent",
		"secret",
		"secret_hash",
		"cookie",
	}
	for _, ev := range events {
		for _, k := range forbiddenKeys {
			assert.NotContains(t, ev.details, k, "event %s must not carry forbidden key %q", ev.event, k)
		}
		raw, err := json.Marshal(ev.details)
		require.NoError(t, err)
		body := string(raw)
		for _, s := range sentinels {
			if s != "" {
				assert.NotContains(t, body, s, "event %s leaked sentinel %q", ev.event, s)
			}
		}
	}
}

func TestLogPolicyTransition_EmitsGlobalSummaryOnlyOnPositiveCommittedEffect(t *testing.T) {
	t.Parallel()

	t.Run("policy_disabled by administrator emits remembered_browser_forgotten without user_id", func(t *testing.T) {
		t.Parallel()
		rec := &auditRecorder{}
		LogPolicyTransition(context.Background(), rec, "administrator", "admin-sub-1", PolicyTransitionResult{
			Changed:       true,
			Reason:        ChangeReasonPolicyDisabled,
			AffectedCount: 7,
		})

		require.Len(t, rec.events, 1)
		assert.Equal(t, "remembered_browser_forgotten", rec.events[0].event)
		assert.Equal(t, map[string]interface{}{
			"reason":         "policy_disabled",
			"affected_count": int64(7),
			"actor_source":   "administrator",
			"logged_in_user": "admin-sub-1",
		}, rec.events[0].details)
		assert.NotContains(t, rec.events[0].details, "user_id")
		assertNoForbiddenBrowserIdentifiers(t, rec.events)
	})

	t.Run("policy_shortened by client emits remembered_browser_expiry_shortened without user_id", func(t *testing.T) {
		t.Parallel()
		rec := &auditRecorder{}
		LogPolicyTransition(context.Background(), rec, "client", "automation-client", PolicyTransitionResult{
			Changed:       true,
			Reason:        ChangeReasonPolicyShortened,
			AffectedCount: 3,
		})

		require.Len(t, rec.events, 1)
		assert.Equal(t, "remembered_browser_expiry_shortened", rec.events[0].event)
		assert.Equal(t, map[string]interface{}{
			"reason":         "policy_shortened",
			"affected_count": int64(3),
			"actor_source":   "client",
			"logged_in_user": "automation-client",
		}, rec.events[0].details)
		assert.NotContains(t, rec.events[0].details, "user_id")
		assertNoForbiddenBrowserIdentifiers(t, rec.events)
	})

	t.Run("unchanged, zero/negative count, invalid actor, invalid reason, or nil logger emit nothing", func(t *testing.T) {
		t.Parallel()
		// Nil logger must not panic.
		LogPolicyTransition(context.Background(), nil, "administrator", "admin-sub", PolicyTransitionResult{
			Changed: true, Reason: ChangeReasonPolicyDisabled, AffectedCount: 2,
		})

		for _, tc := range []struct {
			name        string
			actorSource string
			result      PolicyTransitionResult
		}{
			{"zero result", "administrator", PolicyTransitionResult{}},
			{"changed false with positive count", "administrator", PolicyTransitionResult{Changed: false, Reason: ChangeReasonPolicyDisabled, AffectedCount: 2}},
			{"zero affected count", "administrator", PolicyTransitionResult{Changed: true, Reason: ChangeReasonPolicyDisabled, AffectedCount: 0}},
			{"negative affected count", "client", PolicyTransitionResult{Changed: true, Reason: ChangeReasonPolicyShortened, AffectedCount: -1}},
			{"non-admin actor self", "self", PolicyTransitionResult{Changed: true, Reason: ChangeReasonPolicyDisabled, AffectedCount: 2}},
			{"non-admin actor sign_in", "sign_in", PolicyTransitionResult{Changed: true, Reason: ChangeReasonPolicyShortened, AffectedCount: 2}},
			{"unexpected reason", "administrator", PolicyTransitionResult{Changed: true, Reason: ChangeReasonForgottenAll, AffectedCount: 2}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				rec := &auditRecorder{}
				LogPolicyTransition(context.Background(), rec, tc.actorSource, "caller", tc.result)
				assert.Empty(t, rec.events)
			})
		}
	})
}

func TestLogOwnerForgotten_CoversAllOwnerReasonsAndActorSources(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name  string
		entry OwnerForgottenAudit
		want  map[string]interface{}
	}{
		{
			name: "self forgotten one",
			entry: OwnerForgottenAudit{
				UserID: 42, Reason: audit.RememberedBrowserReasonForgotten, AffectedCount: 1,
				ActorSource: audit.RememberedBrowserActorSourceSelf, LoggedInUser: "user-42-sub",
			},
			want: map[string]interface{}{
				"user_id": int64(42), "reason": "forgotten", "affected_count": int64(1),
				"actor_source": "self", "logged_in_user": "user-42-sub",
			},
		},
		{
			name: "administrator forgotten all",
			entry: OwnerForgottenAudit{
				UserID: 42, Reason: audit.RememberedBrowserReasonForgottenAll, AffectedCount: 4,
				ActorSource: audit.RememberedBrowserActorSourceAdministrator, LoggedInUser: "admin-sub",
			},
			want: map[string]interface{}{
				"user_id": int64(42), "reason": "forgotten_all", "affected_count": int64(4),
				"actor_source": "administrator", "logged_in_user": "admin-sub",
			},
		},
		{
			name: "client account disabled",
			entry: OwnerForgottenAudit{
				UserID: 42, Reason: audit.RememberedBrowserReasonAccountDisabled, AffectedCount: 2,
				ActorSource: audit.RememberedBrowserActorSourceClient, LoggedInUser: "provisioning-client",
			},
			want: map[string]interface{}{
				"user_id": int64(42), "reason": "account_disabled", "affected_count": int64(2),
				"actor_source": "client", "logged_in_user": "provisioning-client",
			},
		},
		{
			name: "self password change",
			entry: OwnerForgottenAudit{
				UserID: 42, Reason: audit.RememberedBrowserReasonPasswordChange, AffectedCount: 3,
				ActorSource: audit.RememberedBrowserActorSourceSelf, LoggedInUser: "user-42-sub",
			},
			want: map[string]interface{}{
				"user_id": int64(42), "reason": "password_change", "affected_count": int64(3),
				"actor_source": "self", "logged_in_user": "user-42-sub",
			},
		},
		{
			name: "tokenless password reset",
			entry: OwnerForgottenAudit{
				UserID: 42, Reason: audit.RememberedBrowserReasonPasswordReset, AffectedCount: 2,
				ActorSource: audit.RememberedBrowserActorSourcePasswordReset,
			},
			want: map[string]interface{}{
				"user_id": int64(42), "reason": "password_reset", "affected_count": int64(2),
				"actor_source": "password_reset",
			},
		},
		{
			name: "admin password set",
			entry: OwnerForgottenAudit{
				UserID: 42, Reason: audit.RememberedBrowserReasonAdminPasswordSet, AffectedCount: 1,
				ActorSource: audit.RememberedBrowserActorSourceAdministrator, LoggedInUser: "admin-sub",
			},
			want: map[string]interface{}{
				"user_id": int64(42), "reason": "admin_password_set", "affected_count": int64(1),
				"actor_source": "administrator", "logged_in_user": "admin-sub",
			},
		},
		{
			name: "operator recovery command",
			entry: OwnerForgottenAudit{
				UserID: 42, Reason: audit.RememberedBrowserReasonRecoveryCommand, AffectedCount: 5,
				ActorSource: audit.RememberedBrowserActorSourceRecoveryCommand, Command: "goiabada-authserver recover",
			},
			want: map[string]interface{}{
				"user_id": int64(42), "reason": "recovery_command", "affected_count": int64(5),
				"actor_source": "recovery_command", "command": "goiabada-authserver recover",
			},
		},
		{
			name: "authenticator removed",
			entry: OwnerForgottenAudit{
				UserID: 42, Reason: audit.RememberedBrowserReasonAuthenticatorRemoved, AffectedCount: 1,
				ActorSource: audit.RememberedBrowserActorSourceSelf, LoggedInUser: "user-42-sub",
			},
			want: map[string]interface{}{
				"user_id": int64(42), "reason": "authenticator_removed", "affected_count": int64(1),
				"actor_source": "self", "logged_in_user": "user-42-sub",
			},
		},
		{
			name: "account deleted",
			entry: OwnerForgottenAudit{
				UserID: 42, Reason: audit.RememberedBrowserReasonAccountDeleted, AffectedCount: 2,
				ActorSource: audit.RememberedBrowserActorSourceAdministrator, LoggedInUser: "admin-sub",
			},
			want: map[string]interface{}{
				"user_id": int64(42), "reason": "account_deleted", "affected_count": int64(2),
				"actor_source": "administrator", "logged_in_user": "admin-sub",
			},
		},
		{
			name: "general user revoked",
			entry: OwnerForgottenAudit{
				UserID: 42, Reason: audit.RememberedBrowserReasonUserRevoked, AffectedCount: 1,
				ActorSource: audit.RememberedBrowserActorSourceClient, LoggedInUser: "sync-client",
			},
			want: map[string]interface{}{
				"user_id": int64(42), "reason": "user_revoked", "affected_count": int64(1),
				"actor_source": "client", "logged_in_user": "sync-client",
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			rec := &auditRecorder{}
			LogOwnerForgotten(context.Background(), rec, tc.entry)

			require.Len(t, rec.events, 1)
			assert.Equal(t, "remembered_browser_forgotten", rec.events[0].event)
			assert.Equal(t, tc.want, rec.events[0].details)
			assert.NotContains(t, rec.events[0].details, "initiating_user_id")
			assertNoForbiddenBrowserIdentifiers(t, rec.events)
		})
	}

	t.Run("zero count, non-positive user, or disallowed actor/reason emit nothing", func(t *testing.T) {
		t.Parallel()
		for _, entry := range []OwnerForgottenAudit{
			{UserID: 0, Reason: "forgotten", AffectedCount: 1, ActorSource: "self"},
			{UserID: 42, Reason: "forgotten", AffectedCount: 0, ActorSource: "self"},
			{UserID: 42, Reason: "forgotten", AffectedCount: -2, ActorSource: "self"},
			{UserID: 42, Reason: "policy_disabled", AffectedCount: 1, ActorSource: "administrator"},
			{UserID: 42, Reason: "replaced", AffectedCount: 1, ActorSource: "sign_in"},
			{UserID: 42, Reason: "forgotten", AffectedCount: 1, ActorSource: "sign_in"},
			{UserID: 42, Reason: "unknown_reason", AffectedCount: 1, ActorSource: "self"},
		} {
			rec := &auditRecorder{}
			LogOwnerForgotten(context.Background(), rec, entry)
			assert.Empty(t, rec.events)
		}
	})
}

// TestSignInAuditContract_Shared1172Handoff verifies the shared #1172 sign-in audit contract
// (#1170 decisions 5 and 12, #1172 decision 9) across synthetic committed outcomes for creation,
// new skip use, cap eviction, cross-owner and same-owner replacement, failed browser saves,
// unissued cookies, and post-save last-use bookkeeping failures.
func TestSignInAuditContract_Shared1172Handoff(t *testing.T) {
	t.Parallel()

	const (
		displacedMgmtID = "11111111111111111111111111111111"
		evictedMgmtID1  = "22222222222222222222222222222222"
		evictedMgmtID2  = "33333333333333333333333333333333"
		createdMgmtID   = "44444444444444444444444444444444"
		sentinelSecret  = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
		sentinelBrowser = "SentinelBrowser/99.1"
		sentinelOS      = "SentinelOS 42"
	)
	mintedSecret, ok := ParseSecret(sentinelSecret)
	require.True(t, ok)
	secretSum := sha256.Sum256([]byte(sentinelSecret))
	digestText := hex.EncodeToString(secretSum[:])
	createdEntry := &ActiveEntry{
		ManagementID: createdMgmtID,
		BrowserName:  sentinelBrowser,
		BrowserOS:    sentinelOS,
		CreatedAt:    time.Date(2026, 11, 5, 9, 0, 0, 0, time.UTC),
		ExpiresAt:    time.Date(2026, 12, 5, 9, 0, 0, 0, time.UTC),
	}

	t.Run("creation requires committed opt-in, browser save, and cookie publication", func(t *testing.T) {
		t.Parallel()
		rec := &auditRecorder{}
		LogSignInOptInOutcome(context.Background(), rec, SignInOptInAudit{
			UserID:   20,
			ClientID: 5,
			Result: OptInResult{
				Created: true,
				Entry:   createdEntry,
				Issued:  newIssuedCookie(mintedSecret, createdEntry.ExpiresAt),
			},
			BrowserSaved:    true,
			CookiePublished: true,
		})

		require.Len(t, rec.events, 1)
		assert.Equal(t, "remembered_browser_created", rec.events[0].event)
		assert.Equal(t, map[string]interface{}{
			"user_id":        int64(20),
			"client_id":      int64(5),
			"reason":         "opt_in",
			"affected_count": int64(1),
			"actor_source":   "sign_in",
		}, rec.events[0].details)
		assert.NotContains(t, rec.events[0].details, "initiating_user_id")
		assertNoForbiddenBrowserIdentifiers(t, rec.events, createdMgmtID, sentinelBrowser, sentinelOS, sentinelSecret, digestText)
	})

	t.Run("failed browser save or unpublished cookie suppresses creation without hiding committed replacement and eviction", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name            string
			browserSaved    bool
			cookiePublished bool
		}{
			{"browser save failed", false, false},
			{"browser saved but cookie not published", true, false},
			{"cookie published flag without browser save", false, true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				rec := &auditRecorder{}
				LogSignInOptInOutcome(context.Background(), rec, SignInOptInAudit{
					UserID:   20,
					ClientID: 5,
					Result: OptInResult{
						Created: true,
						Entry:   createdEntry,
						AuditRemovals: []Removal{
							{UserID: 10, ManagementID: displacedMgmtID, Reason: ChangeReasonReplaced},
							{UserID: 20, ManagementID: evictedMgmtID1, Reason: ChangeReasonEvicted},
							{UserID: 20, ManagementID: evictedMgmtID2, Reason: ChangeReasonEvicted},
						},
					},
					BrowserSaved:    tc.browserSaved,
					CookiePublished: tc.cookiePublished,
				})

				require.Len(t, rec.events, 2, "committed replacement and eviction stand; creation is suppressed")
				assert.Equal(t, "remembered_browser_forgotten", rec.events[0].event)
				assert.Equal(t, map[string]interface{}{
					"user_id":            int64(10),
					"client_id":          int64(5),
					"reason":             "replaced",
					"affected_count":     int64(1),
					"actor_source":       "sign_in",
					"initiating_user_id": int64(20),
				}, rec.events[0].details)

				assert.Equal(t, "remembered_browser_forgotten", rec.events[1].event)
				assert.Equal(t, map[string]interface{}{
					"user_id":        int64(20),
					"client_id":      int64(5),
					"reason":         "evicted",
					"affected_count": int64(2),
					"actor_source":   "sign_in",
				}, rec.events[1].details)
				assert.NotContains(t, rec.events[1].details, "initiating_user_id")
				assertNoForbiddenBrowserIdentifiers(t, rec.events, displacedMgmtID, evictedMgmtID1, evictedMgmtID2, createdMgmtID, sentinelBrowser, sentinelOS)
			})
		}
	})

	t.Run("cross-owner replacement plus eviction plus creation keeps creation free of cross-account links", func(t *testing.T) {
		t.Parallel()
		rec := &auditRecorder{}
		LogSignInOptInOutcome(context.Background(), rec, SignInOptInAudit{
			UserID:   20,
			ClientID: 5,
			Result: OptInResult{
				Created: true,
				Entry:   createdEntry,
				AuditRemovals: []Removal{
					{UserID: 10, ManagementID: displacedMgmtID, Reason: ChangeReasonReplaced},
					{UserID: 20, ManagementID: evictedMgmtID1, Reason: ChangeReasonEvicted},
				},
			},
			BrowserSaved:    true,
			CookiePublished: true,
		})

		require.Len(t, rec.events, 3)
		assert.Equal(t, "remembered_browser_forgotten", rec.events[0].event)
		assert.Equal(t, int64(10), rec.events[0].details["user_id"])
		assert.Equal(t, int64(20), rec.events[0].details["initiating_user_id"])
		assert.Equal(t, "replaced", rec.events[0].details["reason"])

		assert.Equal(t, "remembered_browser_forgotten", rec.events[1].event)
		assert.Equal(t, int64(20), rec.events[1].details["user_id"])
		assert.Equal(t, "evicted", rec.events[1].details["reason"])
		assert.NotContains(t, rec.events[1].details, "initiating_user_id")

		assert.Equal(t, "remembered_browser_created", rec.events[2].event)
		assert.Equal(t, map[string]interface{}{
			"user_id":        int64(20),
			"client_id":      int64(5),
			"reason":         "opt_in",
			"affected_count": int64(1),
			"actor_source":   "sign_in",
		}, rec.events[2].details)
		assert.NotContains(t, rec.events[2].details, "initiating_user_id")
		assertNoForbiddenBrowserIdentifiers(t, rec.events, displacedMgmtID, evictedMgmtID1, createdMgmtID, sentinelBrowser, sentinelOS)
	})

	t.Run("same-owner replacement omits initiating_user_id", func(t *testing.T) {
		t.Parallel()
		rec := &auditRecorder{}
		LogSignInOptInOutcome(context.Background(), rec, SignInOptInAudit{
			UserID:   20,
			ClientID: 5,
			Result: OptInResult{
				Created: true,
				Entry:   createdEntry,
				AuditRemovals: []Removal{
					{UserID: 20, ManagementID: displacedMgmtID, Reason: ChangeReasonReplaced},
				},
			},
			BrowserSaved:    true,
			CookiePublished: true,
		})

		require.Len(t, rec.events, 2)
		assert.Equal(t, "remembered_browser_forgotten", rec.events[0].event)
		assert.Equal(t, map[string]interface{}{
			"user_id":        int64(20),
			"client_id":      int64(5),
			"reason":         "replaced",
			"affected_count": int64(1),
			"actor_source":   "sign_in",
		}, rec.events[0].details)
		assert.NotContains(t, rec.events[0].details, "initiating_user_id")
		assert.Equal(t, "remembered_browser_created", rec.events[1].event)
	})

	t.Run("declined opt-in with no removals emits nothing", func(t *testing.T) {
		t.Parallel()
		rec := &auditRecorder{}
		LogSignInOptInOutcome(context.Background(), rec, SignInOptInAudit{
			UserID:          20,
			ClientID:        5,
			Result:          OptInResult{Created: false},
			BrowserSaved:    true,
			CookiePublished: true,
		})
		assert.Empty(t, rec.events)
	})

	t.Run("new skip emits remembered_browser_used after browser save even when last-use bookkeeping fails", func(t *testing.T) {
		t.Parallel()
		skipResult := NewSkipResult{
			Confirmed: true,
			Entry:     createdEntry,
			LastUse: PendingLastUse{
				valid:        true,
				userID:       20,
				managementID: createdMgmtID,
				usedAt:       time.Date(2026, 11, 6, 10, 0, 0, 0, time.UTC),
			},
		}

		// Simulate post-save last-use bookkeeping failure via PublishSkipLastUse.
		mockDB := datamocks.NewDatabase(t)
		mockDB.On("RunInTransaction", mock.Anything, mock.AnythingOfType("func(*sql.Tx) error")).
			Return(errors.New("bookkeeping tx failed")).Once()
		_, lastUseErr := PublishSkipLastUse(context.Background(), mockDB, skipResult, true, nil)
		require.Error(t, lastUseErr)

		// The completed new skip is still audited after browser save succeeded.
		rec := &auditRecorder{}
		LogSignInSkipOutcome(context.Background(), rec, SignInSkipAudit{
			UserID:       20,
			ClientID:     5,
			Result:       skipResult,
			BrowserSaved: true,
		})

		require.Len(t, rec.events, 1)
		assert.Equal(t, "remembered_browser_used", rec.events[0].event)
		assert.Equal(t, map[string]interface{}{
			"user_id":        int64(20),
			"client_id":      int64(5),
			"reason":         "code_skipped",
			"affected_count": int64(1),
			"actor_source":   "sign_in",
		}, rec.events[0].details)
		assert.NotContains(t, rec.events[0].details, "initiating_user_id")
		assertNoForbiddenBrowserIdentifiers(t, rec.events, createdMgmtID, sentinelBrowser, sentinelOS)
	})

	t.Run("unconfirmed skip or failed browser save emits no remembered_browser_used", func(t *testing.T) {
		t.Parallel()
		confirmed := NewSkipResult{Confirmed: true, Entry: createdEntry}
		for _, outcome := range []SignInSkipAudit{
			{UserID: 20, ClientID: 5, Result: NewSkipResult{Confirmed: false}, BrowserSaved: true},
			{UserID: 20, ClientID: 5, Result: confirmed, BrowserSaved: false},
			{UserID: 0, ClientID: 5, Result: confirmed, BrowserSaved: true},
			{UserID: 20, ClientID: 0, Result: confirmed, BrowserSaved: true},
		} {
			rec := &auditRecorder{}
			LogSignInSkipOutcome(context.Background(), rec, outcome)
			assert.Empty(t, rec.events)
		}
	})
}
