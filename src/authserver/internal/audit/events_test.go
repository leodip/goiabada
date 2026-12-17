package audit

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Properties of the auditEventTypes catalog in events.go, moved here from core/constants with
// the event declarations (#351). Keeping auditEventTypes in sync with the Event* declarations
// beside it in events.go is a convention maintained by hand; these tests check the catalog's
// own invariants (uniqueness, non-empty names, alphabetical order, and required events).

// TestEventTypes_Uniqueness verifies all event types are unique (no duplicates)
func TestEventTypes_Uniqueness(t *testing.T) {
	seen := make(map[string]bool)
	for _, evt := range EventTypes() {
		if seen[evt] {
			t.Errorf("Duplicate audit event type found: %s", evt)
		}
		seen[evt] = true
	}
}

// TestEventTypes_NonEmpty verifies no empty strings in the slice
func TestEventTypes_NonEmpty(t *testing.T) {
	for i, evt := range EventTypes() {
		assert.NotEmpty(t, evt, "EventTypes[%d] is empty", i)
	}
}

// TestEventTypes_RetiresRevokedConsentGrants pins #135 decision 6: a consent withdrawal and a
// disconnect both write disconnected_client, so the old name is no longer written and the catalog
// no longer offers it as a filter value. Entries already stored keep it.
func TestEventTypes_RetiresRevokedConsentGrants(t *testing.T) {
	assert.NotContains(t, EventTypes(), "revoked_consent_grants")
	assert.Contains(t, EventTypes(), "disconnected_client")
}

// TestEventTypes_ContainsCriticalEvents verifies critical audit events are present
func TestEventTypes_ContainsCriticalEvents(t *testing.T) {
	criticalEvents := []string{
		EventAuthSuccessPwd,
		EventAuthFailedPwd,
		EventAuthSuccessOTP,
		EventAuthFailedOTP,
		EventCreatedUser,
		EventDeletedUser,
		// A user deleting their own account (#783 decision 7): the same class as deleted_user,
		// which keeps meaning an administrator's deletion, so an alert on deletions needs both.
		EventDeletedOwnAccount,
		EventCreatedClient,
		EventDeletedClient,
		EventTokenIssuedAuthorizationCodeResponse,
		EventTokenIssuedClientCredentialsResponse,
		EventTokenIssuedRefreshTokenResponse,
		EventUpdatedSMTPSettings,
		EventUpdatedGeneralSettings,
		EventUpdatedSessionsSettings,
		EventUpdatedSignInMethodsSettings,
		EventUpdatedRememberBrowserSettings,
		EventRememberedBrowserCreated,
		EventRememberedBrowserUsed,
		EventRememberedBrowserForgotten,
		EventRememberedBrowserExpiryShortened,
		EventUpdatedTokensSettings,
		EventUpdatedAuditLogsSettings,
		EventRotatedKeys,
		EventRevokedKey,
		// Records a run of reencrypt that moved stored secrets to the current data key (#492
		// decision 8): with the start-up record gone, it is a data key rotation's one trace
		// inside Goiabada.
		EventReencryptedStoredSecrets,
		EventDynamicClientRegistration,
		// Records that a credential change invalidated a user's live authentication state
		// (#106). Security-relevant in the same class as key revocation: if this event ever
		// stopped being emitted, a forced logout would leave no trace.
		EventRevokedUserAuthState,
		// Records that ending one session durably cut off the grants it authorized (#129). Same
		// class as the event above, and for the same reason: deleted_user_session survives
		// either way, so if this one stopped being emitted the security action would leave only
		// a lifecycle record behind and nothing attesting what it revoked.
		EventTerminatedUserSession,
		// Records that flipping a client to public cut off every grant that client held (#245).
		// Same class again: the flip's other effects are all visible on the client row, so if
		// this event stopped being emitted the revocation would be the one part of the action
		// leaving no trace at all.
		EventRevokedClientGrants,
		// Records that a disconnect, or the consent withdrawal that runs one, revoked what the user
		// held with one client (#622, #135). Same class: deleted_user_consent and
		// deleted_own_user_consent name no client and are not written when no consent was
		// deleted, so without it the revocation would leave no trace.
		EventDisconnectedClient,
		// Records that a hinted sign-out revoked the departing client's session-bound grants from
		// the session (#135 decision 9). Same class: deleted_user_session_client says the client
		// left the session, and names nothing it revoked.
		EventRevokedSignOutGrants,
		// Records that turning two-factor authentication on revoked the user's live password-grant
		// grants across every client (#949 decision 5). Same class: enabled_otp says the
		// authenticator was set up, and names nothing it revoked.
		EventRevokedPasswordGrants,
	}

	for _, critical := range criticalEvents {
		assert.Contains(t, EventTypes(), critical,
			"Critical audit event %s not found in EventTypes slice", critical)
	}
}

// TestEventTypes_ReturnsACopy pins that a caller cannot edit the catalog through the slice it
// was handed: the admin API serves the catalog on every request, so one handler sorting or
// truncating its copy would otherwise change what every later request receives (#433).
func TestEventTypes_ReturnsACopy(t *testing.T) {
	first := EventTypes()
	require.NotEmpty(t, first)
	original := first[0]

	first[0] = "tampered"
	_ = append(first[:1], "appended")

	second := EventTypes()
	assert.Equal(t, original, second[0])
	assert.Len(t, second, len(auditEventTypes))
	assert.NotContains(t, second, "tampered")
	assert.NotContains(t, second, "appended")
}

// TestEventTypes_Alphabetical verifies the slice is in alphabetical order
func TestEventTypes_Alphabetical(t *testing.T) {
	types := EventTypes()
	for i := 1; i < len(types); i++ {
		prev := types[i-1]
		curr := types[i]

		if prev > curr {
			t.Errorf("EventTypes is not in alphabetical order: %s should come after %s", prev, curr)
		}
	}
}

// TestEventTypes_CriticalEventValuesAreWireValues pins the stored spelling of the events an
// operator alerts on, as literals rather than through the constants that declare them.
//
// Every other test in this file, and the guard beside it, names the constant, so all of them
// keep passing if a value is edited: they compare the declaration against itself. The value is
// not an implementation detail. It is what is written to the audit_logs table's audit_event
// column and what the admin API's auditEvent filter matches, so editing one orphans every row
// already carrying it and silently breaks whatever alert was watching for it.
//
// The roster is the one TestEventTypes_ContainsCriticalEvents already treats as worth
// naming individually, and it stops there on purpose: a literal for all 100 would be a fourth
// hand-maintained list, which is the liability #351 decision 10 just removed. What these
// fourteen buy is that a value cannot drift without a test saying so (#351).
//
// EventStartedNewUserSession is the one row not on that roster. Its name was misspelled until
// #443 corrected it, and its value never was, so it is the value a reader would be tempted to
// change to match a name.
func TestEventTypes_CriticalEventValuesAreWireValues(t *testing.T) {
	for _, tc := range []struct {
		name     string
		constant string
		want     string
	}{
		{"EventAuthSuccessPwd", EventAuthSuccessPwd, "auth_success_pwd"},
		{"EventAuthFailedPwd", EventAuthFailedPwd, "auth_failed_pwd"},
		{"EventAuthSuccessOTP", EventAuthSuccessOTP, "auth_success_otp"},
		{"EventAuthFailedOTP", EventAuthFailedOTP, "auth_failed_otp"},
		{"EventRevokedUserAuthState", EventRevokedUserAuthState, "revoked_user_auth_state"},
		{"EventTerminatedUserSession", EventTerminatedUserSession, "terminated_user_session"},
		{"EventRevokedClientGrants", EventRevokedClientGrants, "revoked_client_grants"},
		{"EventDisconnectedClient", EventDisconnectedClient, "disconnected_client"},
		{"EventRevokedPasswordGrants", EventRevokedPasswordGrants, "revoked_password_grants"},
		{"EventRevokedSignOutGrants", EventRevokedSignOutGrants, "revoked_sign_out_grants"},
		{"EventRotatedKeys", EventRotatedKeys, "rotated_keys"},
		{"EventRevokedKey", EventRevokedKey, "revoked_key"},
		{"EventAuthCodeReuseDetected", EventAuthCodeReuseDetected, "auth_code_reuse_detected"},
		{"EventRefreshTokenReplayDetected", EventRefreshTokenReplayDetected,
			"refresh_token_replay_detected"},
		{"EventOTPAuthenticatorDisabled", EventOTPAuthenticatorDisabled, "otp_authenticator_disabled"},
		{"EventOTPCodeReplayDetected", EventOTPCodeReplayDetected, "otp_code_replay_detected"},
		{"EventTokenIssuedAuthorizationCodeResponse", EventTokenIssuedAuthorizationCodeResponse,
			"token_issued_authorization_code_response"},
		{"EventStartedNewUserSession", EventStartedNewUserSession, "started_new_user_session"},
		{"EventDeletedOwnAccount", EventDeletedOwnAccount, "deleted_own_account"},
		// A user's download of their own data (#782 decision 4), beside an administrator's
		// exported_user_data: an alert on downloads of a person's data watches both.
		{"EventExportedOwnUserData", EventExportedOwnUserData, "exported_own_user_data"},
		{"EventExportedUserData", EventExportedUserData, "exported_user_data"},
		// Remembered-browser lifecycle and policy effect events (#1170 decisions 5 and 12, #1172 decision 9).
		{"EventRememberedBrowserCreated", EventRememberedBrowserCreated, "remembered_browser_created"},
		{"EventRememberedBrowserUsed", EventRememberedBrowserUsed, "remembered_browser_used"},
		{"EventRememberedBrowserForgotten", EventRememberedBrowserForgotten, "remembered_browser_forgotten"},
		{"EventRememberedBrowserExpiryShortened", EventRememberedBrowserExpiryShortened, "remembered_browser_expiry_shortened"},
		// Deployment sign-in method settings changes and repairs (#1110 decisions 7 and 14).
		{"EventUpdatedSignInMethodsSettings", EventUpdatedSignInMethodsSettings, "updated_sign_in_methods_settings"},
	} {
		assert.Equal(t, tc.want, tc.constant,
			"%s is stored data; changing it orphans every audit_logs row carrying it", tc.name)
		assert.Contains(t, EventTypes(), tc.want,
			"%s is not in the catalog, so the filter dropdown cannot offer it", tc.name)
	}
}

// TestRememberedBrowserAuditVocabulary_StoredValues pins the exact actor_source and reason wire
// values agreed across #1170 decisions 5 and 12 and #1172 decision 9.
func TestRememberedBrowserAuditVocabulary_StoredValues(t *testing.T) {
	actorSources := []struct {
		name     string
		constant string
		want     string
	}{
		{"Self", RememberedBrowserActorSourceSelf, "self"},
		{"Administrator", RememberedBrowserActorSourceAdministrator, "administrator"},
		{"Client", RememberedBrowserActorSourceClient, "client"},
		{"RecoveryCommand", RememberedBrowserActorSourceRecoveryCommand, "recovery_command"},
		{"PasswordReset", RememberedBrowserActorSourcePasswordReset, "password_reset"},
		{"SignIn", RememberedBrowserActorSourceSignIn, "sign_in"},
	}
	seenActors := make(map[string]bool, len(actorSources))
	for _, tc := range actorSources {
		assert.Equal(t, tc.want, tc.constant, "actor_source %s is stored data", tc.name)
		assert.False(t, seenActors[tc.constant], "duplicate actor_source %s", tc.constant)
		seenActors[tc.constant] = true
	}

	reasons := []struct {
		name     string
		constant string
		want     string
	}{
		{"OptIn", RememberedBrowserReasonOptIn, "opt_in"},
		{"CodeSkipped", RememberedBrowserReasonCodeSkipped, "code_skipped"},
		{"PolicyShortened", RememberedBrowserReasonPolicyShortened, "policy_shortened"},
		{"Forgotten", RememberedBrowserReasonForgotten, "forgotten"},
		{"ForgottenAll", RememberedBrowserReasonForgottenAll, "forgotten_all"},
		{"Replaced", RememberedBrowserReasonReplaced, "replaced"},
		{"Evicted", RememberedBrowserReasonEvicted, "evicted"},
		{"PolicyDisabled", RememberedBrowserReasonPolicyDisabled, "policy_disabled"},
		{"PasswordChange", RememberedBrowserReasonPasswordChange, "password_change"},
		{"PasswordReset", RememberedBrowserReasonPasswordReset, "password_reset"},
		{"AdminPasswordSet", RememberedBrowserReasonAdminPasswordSet, "admin_password_set"},
		{"AccountDisabled", RememberedBrowserReasonAccountDisabled, "account_disabled"},
		{"RecoveryCommand", RememberedBrowserReasonRecoveryCommand, "recovery_command"},
		{"AuthenticatorRemoved", RememberedBrowserReasonAuthenticatorRemoved, "authenticator_removed"},
		{"AccountDeleted", RememberedBrowserReasonAccountDeleted, "account_deleted"},
		{"UserRevoked", RememberedBrowserReasonUserRevoked, "user_revoked"},
	}
	seenReasons := make(map[string]bool, len(reasons))
	for _, tc := range reasons {
		assert.Equal(t, tc.want, tc.constant, "reason %s is stored data", tc.name)
		assert.False(t, seenReasons[tc.constant], "duplicate reason %s", tc.constant)
		seenReasons[tc.constant] = true
	}

	assert.Equal(t, "administrator", SignInMethodsActorSourceAdministrator)
	assert.Equal(t, "client", SignInMethodsActorSourceClient)
	assert.Equal(t, "recovery_command", SignInMethodsActorSourceRecoveryCommand)
}
