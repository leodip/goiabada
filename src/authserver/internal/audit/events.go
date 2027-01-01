// Package audit records the auth server's security events. Logger writes each one to the
// console, the audit_logs table or both, as the settings' two switches say, and never fails the
// request that raised it. This file declares every event name and the catalog of them the admin
// console's filter dropdown is built from.
//
// The names live in the auth server because it is the only process that emits one: every call to
// Logger.Log in this tree is made from this module, and the admin console names no event
// at all. It reaches the catalog over GET /api/v1/admin/audit-logs/event-types instead of
// compiling it in, so an event added here reaches the dropdown without that binary being
// rebuilt (#351).
//
// The value is what is persisted in the audit_logs table's audit_event column and what the
// admin API's auditEvent filter matches, so a string here is stored data and changing one
// orphans every row already carrying it. Each name carries the Event prefix, the standard
// library's shape for a family of named values (http.MethodGet, http.StatusOK), which keeps
// the events together in godoc. A name can change without its value; a value cannot change at
// all.
//
// Adding an event means two edits in this file, the declaration and its entry in
// auditEventTypes, kept together by hand: an event declared without a catalog entry is written
// to audit_logs and absent from the operator's filter dropdown.
package audit

import "slices"

const (
	// EventAuthFailedPwd records a password that failed verification on the sign-in page (with
	// identifier_digest, and user_id when an account matched, #719 decision 6).
	EventAuthFailedPwd         = "auth_failed_pwd" //nolint:gosec // G101: an audit event name, not a credential
	EventAuthFailedOTP         = "auth_failed_otp"
	EventAuthSuccessPwd        = "auth_success_pwd" //nolint:gosec // G101: an audit event name, not a credential
	EventAuthSuccessOTP        = "auth_success_otp"
	EventUserDisabled          = "user_disabled"
	EventStartedNewUserSession = "started_new_user_session"
	EventBumpedUserSession     = "bumped_user_session"
	EventCreatedAuthCode       = "created_auth_code"
	EventSavedConsent          = "saved_consent"
	// The acceptance step (#622). accepted_legal_document records one document a user accepted at
	// the step, after the acceptances commit, with user_id, client_id (the app being signed in
	// to), legal_document_id, short_name and version. declined_legal_documents records a decline,
	// with user_id and client_id: nothing is stored, and the next sign-in asks again.

	EventAcceptedLegalDocument  = "accepted_legal_document"
	EventDeclinedLegalDocuments = "declined_legal_documents"
	// EventTokenIssuedAuthorizationCodeResponse records an authorization code redeemed for tokens,
	// with code_id, and the code's user_id and client_id (#780 decision 5).
	EventTokenIssuedAuthorizationCodeResponse = "token_issued_authorization_code_response"
	EventTokenIssuedClientCredentialsResponse = "token_issued_client_credentials_response"
	// EventTokenIssuedRefreshTokenResponse records a refresh token redeemed for new tokens, with
	// refresh_token_jti, user_id and client_id, and flow: auth_code for a token an authorization
	// code produced, which adds its code_id and takes the user and client from the code, or ropc
	// for one the password grant produced, which takes them from the token's own row (#780
	// decision 5).
	EventTokenIssuedRefreshTokenResponse = "token_issued_refresh_token_response" //nolint:gosec // G101: an audit event name, not a credential
	// EventTokenIssuedImplicitResponse is logged when tokens are issued via implicit flow.
	// SECURITY NOTE: Implicit flow is deprecated in OAuth 2.1.
	EventTokenIssuedImplicitResponse = "token_issued_implicit_response"
	// EventTokenIssuedROPCResponse is logged when tokens are issued via ROPC flow.
	// RFC 6749 Section 4.3
	// SECURITY NOTE: ROPC is deprecated in OAuth 2.1 due to credential exposure risks.
	EventTokenIssuedROPCResponse = "token_issued_ropc_response" //nolint:gosec // G101: an audit event name, not a credential
	// EventTokenScopeDenied is logged when a token request fails scope validation, on any grant
	// type. Emitted from a single call site in HandleTokenPost, after ValidateTokenRequest has
	// failed with an invalid_scope error, so every row follows a successful authentication of
	// whichever principal that grant authenticates.
	//
	// Not every row is an authorization denial. The predicate covers every authenticated
	// invalid_scope failure, of which only "not granted to the client", an administrative scope
	// the client may not request, "the user does not have permission" and a refresh asking for a
	// scope its grant does not hold are authorization decisions; over-long scope, offline_access
	// alone on the password grant or a narrowed refresh (#903), malformed format, unknown resource
	// or permission, an OpenID Connect scope on the client credentials grant, and a client
	// credentials request that omits scope from a client holding no permissions (recorded with an
	// empty scope) usually mean a misconfigured client. See the call site for the full accounting,
	// including the one branch outside it.
	//
	// The name is deliberately grant-agnostic and sorts after the five
	// token_issued_* events, so a token_* filter groups token issuance with scope denials. That
	// is NOT the whole token endpoint: it also emits user_disabled, bumped_user_session and
	// auth_code_reuse_detected, none of which carry the prefix.
	//
	// The payload names the requested client_identifier and the resolved client_id. The
	// password and refresh grants also record user_id. Client credentials authenticates
	// the client itself and has no user. The password grant authenticates the user, but
	// only a confidential client proves its identity. For a public password client both
	// client fields name the registration the caller supplied. A refresh authenticates
	// confidential clients. For both public and confidential clients, it checks the
	// token belongs to the named client before comparing scopes.
	EventTokenScopeDenied = "token_scope_denied"
	// EventROPCAuthFailed is logged when ROPC authentication fails.
	// This includes invalid credentials, disabled users, 2FA-blocked users and users who owe a
	// legal document: every invalid_grant of a password grant. Only invalid credentials are
	// charged to the rate limiter's failure budgets (#908).
	EventROPCAuthFailed = "ropc_auth_failed"
	// EventAuthCodeReuseDetected is logged when an authorization code is replayed
	// at the token endpoint by an authenticated requester (correct client_id,
	// redirect_uri, client_secret/PKCE). Per RFC 6749 Section 4.1.2 the server
	// revokes the grant descended from that code alone and leaves the user
	// session and other grants untouched (#949 decision 1).
	EventAuthCodeReuseDetected = "auth_code_reuse_detected"
	// EventRefreshTokenReplayDetected records an authenticated presentation of an
	// already-revoked refresh token that caused at least one live member of the
	// same rotation family to be revoked. Per RFC 9700 Section 4.14.2, rotation
	// responds to an invalidated refresh token by revoking the active one, since
	// the server cannot tell which presenter is legitimate.
	//
	// It does NOT assert malicious intent. Under the strict rotation policy this
	// event can legitimately describe a concurrent duplicate whose lookup landed
	// after the winner's claim (#128).
	//
	// A presentation that revokes nothing emits no event, so an idempotent no-op
	// (a family already fully revoked, or a repeated replay) cannot amplify the
	// audit log.
	EventRefreshTokenReplayDetected = "refresh_token_replay_detected"
	// EventOTPCodeReplayDetected records a TOTP code that validated against the user's
	// secret but whose time step could not be claimed, which per RFC 6238 Section 5.2
	// means the code had already been used. At browser sign-in (including enrollment) it is
	// emitted alongside EventAuthFailedOTP rather than instead of it, whereas Account API
	// enablement emits no EventAuthFailedOTP for a replay: a replayed code is a far stronger
	// signal than a mistyped one, usually a real-time phishing proxy, and it deserves to be
	// alertable on its own (#111 decision 5).
	//
	// It does NOT assert malicious intent, and it is not proof of replay. The claim is a
	// compare-and-set, so a false return only says no row transitioned; callers re-read
	// the user row and skip this event if the user vanished, leaving an already-consumed
	// step or an authenticator disabled or replaced under this very request. See
	// TryConsumeUserOTPStep for the full accounting.
	//
	// Payload: user_id and the matched time step, so an operator can see which code was
	// replayed, plus logged_in_user when the account API raised it. Never the code itself. The caller learns nothing either way: a replay
	// renders the same generic incorrect-code response as a wrong code.
	EventOTPCodeReplayDetected = "otp_code_replay_detected"
	// EventOTPAuthenticatorDisabled records the refused code that brought a user's
	// consecutive failed attempts against their authenticator to
	// record.OTPConsecutiveFailureLimit at sign-in, disabling it until
	// a new one is set up (NIST SP 800-63B section 3.2.2, #489). Emitted once per disable:
	// the count's statement reports the one call that reached the limit, and the codes
	// refused after it move nothing and raise nothing more. It accompanies EventAuthFailedOTP.
	//
	// It is the evidence that someone holds the user's password or one of their sessions,
	// since the code form sits behind the password or a step-up from a session, and the
	// reason the user's correct codes are refused from then on, which the submitter is never
	// told (#489 decision 2).
	//
	// Payload: user_id.
	EventOTPAuthenticatorDisabled = "otp_authenticator_disabled"
	// EventRateLimitExceeded records that a rate limiter refused a request. It exists
	// because a rejected request never reaches the handler, so a sustained guessing run
	// shows N audited credential failures and then silence, and nothing in the log
	// distinguishes "they stopped" from "we are throttling them". RFC 6749 Section 4.3.2
	// names "generating alerts" as the alternative to rate limiting, so recording the
	// intervention is the compensating control that MUST contemplates (#219).
	//
	// Deliberately NOT emitted on every rejection. Every audit write is a settings read
	// plus a table insert on an unauthenticated path, so an event per 429 would turn the
	// rate limiter into the write amplifier it exists to stop (#212). Each limiter pairs
	// with a gate of one event per key per window, which bounds the writes by construction
	// rather than by convention. The gate shares its limiter's window and phase, so the
	// guarantee is exactly one event per key per window (#276).
	//
	// Payload: the limiter name, plus the identifier that limiter's neighbours already
	// carry: identifier_digest, the digest of the sign-in name typed into the sign-in,
	// registration or forgot-password form or named by the password grant, never the name
	// itself (#522 decision 10), with the client block beside it on the password tiers; the
	// user id for the OTP tier; the caller for the account API's tiers; and the client block
	// for IP tiers. When a capped per-identifier limiter (forgot_pwd_email or register_email)
	// refuses an uncounted name at its 100,000-entry per-window cap, it writes limiter and
	// reason limiter_full with no identifier_digest or ip, at most once per limiter per window
	// on each instance (#950 decisions 3 to 5).
	EventRateLimitExceeded = "rate_limit_exceeded"

	// EventCreatedUser records an account created by self-registration, activation, or an
	// administrator through POST /api/v1/admin/users/create.
	//
	// Payload: user_id; email_digest (when set); username_digest (when set); logged_in_user on admin creation; and default_roles and
	// default_groups, the direct default roles ({id, role_identifier}) and group memberships
	// ({id, group_identifier}) committed in the creation transaction (empty arrays when none were
	// configured, excluding roles inherited through a default group and targets omitted by
	// deletion) (#1122 decision 6).
	EventCreatedUser              = "created_user"
	EventActivatedAccount         = "activated_account"
	EventDeletedUserSessionClient = "deleted_user_session_client"
	EventLogout                   = "logout"

	EventRotatedKeys = "rotated_keys"
	EventRevokedKey  = "revoked_key"
	// EventReencryptedStoredSecrets records a run of `goiabada-authserver reencrypt` that
	// re-encrypted at least one stored secret to the current data key, written as the run ends,
	// whether or not it ended cleanly (#492 decision 8).
	//
	// Payload: command (the command, as recover names itself); reencrypted, how many values it
	// re-encrypted; unreadable, how many neither data key opened. Never a key, a fingerprint or a
	// value.
	EventReencryptedStoredSecrets = "reencrypted_stored_secrets"
	// EventPreparedAdminConsoleClientSecretRotation records that `goiabada-authserver
	// rotate-admin-console-secret prepare` staged a replacement secret for admin-console-client
	// (#1033). Payload: command and client_id; never a secret, fingerprint or value.
	EventPreparedAdminConsoleClientSecretRotation = "prepared_admin_console_client_secret_rotation"
	// EventCompletedAdminConsoleClientSecretRotation records that `goiabada-authserver
	// rotate-admin-console-secret complete` promoted the staged secret to active and retired the
	// previous secret (#1033). Payload: command and client_id; never a secret, fingerprint or value.
	EventCompletedAdminConsoleClientSecretRotation = "completed_admin_console_client_secret_rotation"
	// EventCancelledAdminConsoleClientSecretRotation records that `goiabada-authserver
	// rotate-admin-console-secret cancel` discarded the pending staged secret (#1033).
	// Payload: command and client_id; never a secret, fingerprint or value.
	EventCancelledAdminConsoleClientSecretRotation = "cancelled_admin_console_client_secret_rotation"
	// EventDeletedUserSession records that a session row is gone: replaced or swept by a sign-in,
	// ended by a handover to another user, by signing out, or by its user or an administrator.
	//
	// Payload: user_session_id; user_id, the session's user, which is not always the user signing in
	// (a handover, a same-device sweep); logged_in_user; and reason, one of the DeletedUserSession
	// values below. Every row carries all four whatever site wrote it (#564 decision 7, #780
	// decision 5).
	EventDeletedUserSession = "deleted_user_session"
	// EventUpdatedRedirectURIs records a successful save of a client's redirect URIs through
	// PUT /api/v1/admin/clients/{id}/redirect-uris (with client_id and logged_in_user, emitted
	// even when the saved list is unchanged), or an addition of the admin console's callback by
	// `recover --register-admin-console-uris` (with client_id and command, emitted only when the
	// address was missing, #738 decision 6).
	EventUpdatedRedirectURIs      = "updated_redirect_uris"
	EventUpdatedClientPermissions = "updated_client_permissions"
	EventDeletedClient            = "deleted_client"
	// EventCreatedClient records a client created through POST /api/v1/admin/clients, with
	// client_id, client_identifier, allow_remembered_browser and logged_in_user (#1168 decision 5).
	EventCreatedClient              = "created_client"
	EventDynamicClientRegistration  = "dynamic_client_registration"
	EventUpdatedResourcePermissions = "updated_resource_permissions"
	EventDeletedResource            = "deleted_resource"
	EventUpdatedResource            = "updated_resource"
	EventCreatedResource            = "created_resource"
	EventUserAddedToGroup           = "user_added_to_group"
	EventClientAddedToGroup         = "client_added_to_group"
	// The legal documents (#622), written by the admin API after each committed change, every row
	// with legal_document_id, short_name and logged_in_user. created_legal_document adds kind and
	// published_legal_document the version number it published. A draft save that only changed
	// the draft writes updated_legal_document_draft; publishing writes no draft event.
	// updated_legal_document_apps records a change of the apps a document applies to, with
	// applies_to (all_apps or selected_apps), added_client_ids and removed_client_ids.

	EventCreatedLegalDocument      = "created_legal_document"
	EventUpdatedLegalDocumentApps  = "updated_legal_document_apps"
	EventUpdatedLegalDocumentDraft = "updated_legal_document_draft"
	EventPublishedLegalDocument    = "published_legal_document"
	EventRetiredLegalDocument      = "retired_legal_document"
	EventRestoredLegalDocument     = "restored_legal_document"
	EventDeletedLegalDocument      = "deleted_legal_document"
	EventUserRemovedFromGroup      = "user_removed_from_group"
	EventClientRemovedFromGroup    = "client_removed_from_group"
	EventCreatedGroup              = "created_group"
	EventUpdatedGroup              = "updated_group"
	EventDeletedGroup              = "deleted_group"
	EventDeleteGroupAttribute      = "deleted_group_attribute"
	EventAddedGroupAttribute       = "added_group_attribute"
	EventUpdatedGroupAttribute     = "updated_group_attribute"
	EventAddedGroupPermission      = "added_group_permission"
	EventDeletedGroupPermission    = "deleted_group_permission"
	// Roles, their permissions, and their holder assignments (#1116 decision 22).

	EventCreatedRole             = "created_role"
	EventUpdatedRole             = "updated_role"
	EventDeletedRole             = "deleted_role"
	EventAddedRolePermission     = "added_role_permission"
	EventDeletedRolePermission   = "deleted_role_permission"
	EventAddedUserRole           = "added_user_role"
	EventDeletedUserRole         = "deleted_user_role"
	EventAddedGroupRole          = "added_group_role"
	EventDeletedGroupRole        = "deleted_group_role"
	EventAddedClientRole         = "added_client_role"
	EventDeletedClientRole       = "deleted_client_role"
	EventAddedUserPermission     = "added_user_permission"
	EventDeletedUserPermission   = "deleted_user_permission"
	EventDeleteUserAttribute     = "deleted_user_attribute"
	EventAddedUserAttribute      = "added_user_attribute"
	EventUpdatedUserAttribute    = "updated_user_attribute"
	EventDeletedUser             = "deleted_user"
	EventUpdatedSMTPSettings     = "updated_smtp_settings"
	EventUpdatedSignInIdentifier = "updated_sign_in_identifier"
	EventUpdatedGeneralSettings  = "updated_general_settings"
	// EventUpdatedNewUserDefaults records a committed replacement of the new-user default roles and
	// groups through PUT /api/v1/admin/settings/new-user-defaults (#1122 decision 6).
	//
	// Payload: logged_in_user, added_roles, removed_roles (each {id, role_identifier}),
	// added_groups and removed_groups (each {id, group_identifier}), always non-nil arrays sorted
	// by identifier ascending.
	EventUpdatedNewUserDefaults  = "updated_new_user_defaults"
	EventUpdatedSessionsSettings = "updated_sessions_settings"
	// EventUpdatedSignInMethodsSettings records a committed change, reorder or repair of the
	// deployment sign-in method policy through PUT /api/v1/admin/settings/sign-in-methods or
	// `recover --reset-sign-in-methods` (#1110 decisions 7 and 14). Formatting-only differences
	// and true no-ops write none.
	//
	// Payload: old and new maps each holding ordered level1 and level2 string arrays, plus
	// old.invalid_levels (ascending integer array of affected levels) only when repairing invalid
	// stored data (omitted otherwise); actor_source (administrator, client or recovery_command);
	// admin_console_exclusions_cleared (true when recovery cleared admin-console-client
	// exclusions, omitted otherwise); and logged_in_user for API calls or command
	// ("goiabada-authserver recover") for recovery, without user_id, raw stored text, email,
	// credentials, account attributes or holdings.
	EventUpdatedSignInMethodsSettings   = "updated_sign_in_methods_settings"
	EventUpdatedRememberBrowserSettings = "updated_remember_browser_settings"
	// Remembered-browser lifecycle and policy effect events (#1170 decisions 5 and 12, #1172
	// decision 9). Never carry management IDs, display labels, session identifiers, cookies,
	// digests, or raw user agents. Every entry carries reason, a positive affected_count, and
	// actor_source, plus user_id for owner-scoped events, logged_in_user for API callers, client_id
	// for sign-in events, and command for operator recovery.

	// EventRememberedBrowserCreated records a remembered browser minted by an explicit opt-in
	// sign-in after both the binding transaction committed and browser save and cookie publication
	// succeeded (reason: opt_in, actor_source: sign_in, user_id, client_id, affected_count: 1).
	// Creation stays free of cross-account links.
	EventRememberedBrowserCreated = "remembered_browser_created"
	// EventRememberedBrowserUsed records a confirmed new TOTP skip at sign-in after browser save
	// succeeded, even if post-save last-use bookkeeping fails (reason: code_skipped, actor_source:
	// sign_in, user_id, client_id, affected_count: 1). SSO reuse emits no event.
	EventRememberedBrowserUsed = "remembered_browser_used"
	// EventRememberedBrowserForgotten records committed removal of one or more remembered browsers:
	// individually (forgotten), all for one owner (forgotten_all), globally on policy disable
	// (policy_disabled, with no user_id), on sign-in replacement or cap eviction (replaced or
	// evicted, standing even when browser save fails), or on user-wide security changes
	// (password_change, password_reset, admin_password_set, account_disabled, recovery_command,
	// authenticator_removed, or account_deleted). Only a cross-account replacement
	// may carry initiating_user_id in details, which both personal-data downloads strip.
	EventRememberedBrowserForgotten = "remembered_browser_forgotten"
	// EventRememberedBrowserExpiryShortened records a committed global remembered-browser lifetime
	// shortening that capped at least one row's deadline (reason: policy_shortened, positive
	// affected_count, actor_source, logged_in_user, with no user_id).
	EventRememberedBrowserExpiryShortened = "remembered_browser_expiry_shortened"
	EventUpdatedTokensSettings            = "updated_tokens_settings"
	EventUpdatedTurnstileSettings         = "updated_turnstile_settings"
	// The brands (#810 decision 5), written by the admin API after each committed change, every
	// row with brand_id, brand_name and logged_in_user. updated_brand adds the appearance, theme,
	// assets, footer and custom CSS details it saved. updated_default_brand names the new default as brand_id and brand_name and
	// the one it replaced as old_brand_id and old_brand_name; a make-default that changes nothing
	// writes none. deleted_brand adds client_count, how many clients the deletion moved to the
	// default brand (#812 decision 3); no event is written for each client it moved.
	// uploaded_brand_asset is an asset stored by an upload (#813 decision 10), with brand_asset_id,
	// kind and logged_in_user and no brand: the brand write that names the asset is its own event.

	EventCreatedBrand        = "created_brand"
	EventUpdatedBrand        = "updated_brand"
	EventDeletedBrand        = "deleted_brand"
	EventUpdatedDefaultBrand = "updated_default_brand"
	EventUploadedBrandAsset  = "uploaded_brand_asset"
	// The email templates (#818 decision 13), written by the admin API after each committed change,
	// every row with email_template (the email's identifier), language and logged_in_user, and never
	// a subject, a body or a label. updated_email_template is a save that leaves an edit stored, and
	// adds edited_fields, which of subject, button_label and body the edit now holds.
	// reset_email_template is an edit removed, by a reset or by a save whose text is the built-in
	// one; a reset where there was no edit writes none.

	EventUpdatedEmailTemplate     = "updated_email_template"
	EventResetEmailTemplate       = "reset_email_template"
	EventUpdatedAuditLogsSettings = "updated_audit_logs_settings"
	EventUpdatedWebOrigins        = "updated_web_origins"
	// EventUpdatedClientSettings records a committed general-settings save through
	// PUT /api/v1/admin/clients/{id}, with client_id, logged_in_user, and old/new maps of
	// allow_remembered_browser (and disabled_sign_in_methods when changed) (#1168 decision 5).
	EventUpdatedClientSettings        = "updated_client_settings"
	EventUpdatedClientTokens          = "updated_client_tokens"
	EventUpdatedClientAuthentication  = "updated_client_authentication"
	EventUpdatedClientOAuth2Flows     = "updated_client_oauth2_flows"
	EventUpdatedUserDetails           = "updated_user_details"
	EventUpdatedUserProfile           = "updated_user_profile"
	EventUpdatedOwnProfile            = "updated_own_profile"
	EventRequestedOwnEmailChange      = "requested_own_email_change"
	EventCancelledOwnEmailChange      = "cancelled_own_email_change"
	EventUpdatedOwnUsername           = "updated_own_username"
	EventUpdatedOwnEmail              = "updated_own_email"
	EventUpdatedOwnPhone              = "updated_own_phone"
	EventUpdatedOwnAddress            = "updated_own_address"
	EventUpdatedUserEmail             = "updated_user_email"
	EventUpdatedUserPhone             = "updated_user_phone"
	EventUpdatedUserAddress           = "updated_user_address"
	EventUpdatedUserAuthentication    = "updated_user_authentication"
	EventDeletedUserConsent           = "deleted_user_consent"
	EventDeletedOwnUserConsent        = "deleted_own_user_consent"
	EventVerifiedEmail                = "verified_email"
	EventSentEmailVerificationMessage = "sent_email_verification_message"
	EventFailedEmailVerificationCode  = "failed_email_verification_code"
	EventFailedResetPasswordCode      = "failed_reset_password_code"
	// EventDeletedOwnAccount records a user deleting their own account from the auth server's account pages,
	// written after the deletion commits, naming the user by user_id and logged_in_user and never by
	// address (#783 decision 7). EventDeletedUser keeps meaning an administrator's deletion.
	EventDeletedOwnAccount = "deleted_own_account"
	// EventFailedAccountActivationCode records a refused self-registration activation link, the
	// twin of EventFailedResetPasswordCode: both emailed-link flows answer every refusal with one
	// page, so this entry is the only place the cause is visible, and a burst of them is what
	// probing activation links looks like. It replaced a Warn record in #435.
	//
	// Payload: reason (the reset flow's names for the same states), the client IP, and
	// pre_registration_id only when the lookup resolved a pre-registration the link's code matched.
	EventFailedAccountActivationCode = "failed_account_activation_code"
	// EventRequestedPasswordReset records one forgot-password request, written exactly once for
	// every POST that reaches the handler, a malformed address included. Every well-formed
	// request is answered with the same "link sent" page whatever became of it, so this entry is
	// the only place an administrator can see why a user was sent nothing (#404 decision 6). A
	// request the rate limiter refuses never reaches the handler and is EventRateLimitExceeded's.
	//
	// Written once the outcome is decided and before any mail is sent, so code_issued says a code
	// was stored, not that the mail went out: a send failure is an Error log line carrying the
	// same request id, never a second entry.
	//
	// Payload: ip, the client IP truncated as the reset refusals record it; identifier_digest, the
	// SHA-256 hex of the submitted sign-in name normalized as the lookup normalizes it, never the
	// name itself, so the table does not collect every name typed into an unauthenticated form;
	// user_id, present only when an account matched; and outcome, one of code_issued,
	// unknown_address, unverified_address, account_disabled, account_changed, invalid_address,
	// rate_limited or server_error, the last a request the server failed before deciding it (the lookup, or
	// the code's encryption or store), whose cause is the Error log line on the same request id.
	// The digest is a pseudonym, not a secret: anyone holding a candidate address can test it.
	EventRequestedPasswordReset = "requested_password_reset"
	// EventRequestedRegistration records one self-registration request made while registration
	// requires email verification, the twin of EventRequestedPasswordReset: written exactly once
	// for every POST in that mode that reaches the handler, a malformed address included. Every
	// well-formed request is answered with the same "check your email" page whatever became of
	// it, so this entry is the only place an administrator can see what it led to (#207
	// decision 8). A request the rate limiter refuses never reaches the handler and is
	// EventRateLimitExceeded's. Registration without verification writes created_user instead.
	//
	// Written once the outcome is decided and before any mail is sent, so link_issued and
	// notice_issued say what was issued, not that the mail went out: a send failure is an Error
	// log line carrying the same request id, never a second entry.
	//
	// Payload: ip, the client IP truncated as the emailed-link records truncate it; email_digest,
	// the SHA-256 hex of the submitted address normalized as the lookups normalize it, never the
	// address itself; user_id, present only when an account matched; pre_registration_id, present
	// only when a pending registration was written or found; and outcome, one of link_issued (a
	// new pending registration, or a dead one given a fresh code, and its link), link_pending (a
	// pending registration that can still complete; nothing sent), notice_issued (a verified,
	// enabled account, sent a notice that it already exists), unverified_address (an enabled
	// account whose address is not verified; nothing sent), account_disabled (a disabled account,
	// verified or not; nothing sent), replacement_lost (a dead pending registration whose
	// conditional replacement was declined, because another request replaced it first; nothing
	// sent), invalid_address (the form was redrawn with its error) or server_error (the server failed
	// before deciding; the cause is the Error log line on the same request id).
	//
	// It replaced created_pre_registration, which recorded the address in plain text and only
	// for a new one. Rows already written under that name keep it; nothing writes it any more.
	EventRequestedRegistration = "requested_registration"
	EventChangedPassword       = "changed_password"
	// EventRevokedUserAuthState records that a credential change invalidated a user's live
	// authentication state: their generation advanced, their sessions were terminated and their
	// refresh tokens revoked. Emitted by the five sites that perform that action AFTER their
	// transaction commits, on success only, and emitted even when nothing was found to revoke,
	// so the event attests that the action happened rather than that something was there to
	// sweep (#106 decision 7). Its `reason` field distinguishes the sites: password_reset,
	// password_change, admin_password_set, account_disabled or recovery_command, the `recover`
	// subcommand's, which names the command under `command` and leaves logged_in_user empty (#498).
	// Another, email_collision_backfill, existed until #351 replaced the startup pass that emitted
	// it with migration 000047 and a pre-flight that refuses to migrate rather than disabling an
	// account nobody asked about.
	//
	// Deliberately NOT EventUserDisabled, which already means "a disabled user was rejected"
	// and is emitted wherever an auth path refuses one: /auth/authorize, the password and OTP
	// steps, /auth/completed, /auth/issue, the token endpoint and /userinfo. Overloading it would
	// make that event ambiguous.
	EventRevokedUserAuthState = "revoked_user_auth_state"
	// EventTerminatedUserSession records that ending a session durably cut off the grants that
	// session authorized: the authorization codes issued through it are marked revoked, its
	// refresh tokens including offline ones are revoked, and the session row is deleted. Emitted
	// AFTER the termination's transaction commits, on success only, by the account API's and the
	// admin API's session-termination endpoints and by /auth/completed, which ends the session of
	// another user the browser arrived with (#133), and emitted even when nothing was found to
	// revoke, so the event attests that the action happened (#129 decision 9).
	//
	// It accompanies EventDeletedUserSession rather than replacing it. The two carry different
	// meanings, one a session-lifecycle fact and one a security action, and leaving the older
	// event's fields as they were keeps any external consumer parsing it strictly working. The
	// consequence is that both are emitted per action, so THIS is the event to count for
	// terminations and deleted_user_session is the lifecycle record beside it.
	//
	// Its payload carries user_id, user_session_id, session_identifier, revoked_refresh_token_jtis and
	// revoked_code_count, plus logged_in_user. Codes get a count rather than a list of ids because no
	// event here lists code ids, and a count answers the only question an auditor has, whether
	// anything was revoked.
	EventTerminatedUserSession = "terminated_user_session"
	// EventRevokedClientGrants records that a client-scoped security action cut off every grant
	// one client holds: its not-yet-revoked authorization codes are marked revoked and its
	// refresh tokens, through both linkage shapes, are revoked. Emitted by the
	// confidential-to-public flip and by a settings save that changed the client's identifier,
	// each AFTER its transaction commits, on success only, and emitted even when nothing was found
	// to revoke, so the event attests that the action happened rather than that something was
	// there to sweep (#245 decision 4, #710 decision 5). Its `reason` field says which:
	// client_became_public or client_identifier_changed.
	//
	// Deliberately NOT EventRevokedUserAuthState, whose payload asserts a generation bracket and
	// a list of terminated sessions. This action advances no generation and ends no session: it
	// is scoped to one client, so the users of that client stay signed in everywhere else. The
	// access tokens of the revoked grants are refused at once at the auth server's own endpoints
	// and at introspection, since each names its grant (#676 decision 1).
	//
	// Its payload carries client_id, reason, revoked_code_count and revoked_refresh_token_jtis, plus
	// logged_in_user. Codes get a count rather than a list of ids, following
	// terminated_user_session, because no event here lists code ids and a count answers the only
	// question an auditor has, whether anything was revoked.
	EventRevokedClientGrants = "revoked_client_grants"
	// EventDisconnectedClient records that a disconnect ended what one user held with one client
	// (#622, #135): it marked the user's codes with that client not yet redeemed revoked, revoked
	// the refresh tokens the user holds with it, through both linkage shapes, recorded each of
	// their rotation families revoked, and deleted the stored consent when there was one.
	// Withdrawing a consent is a disconnect of that consent's client, so the account API's and the
	// admin API's consent deletions write it. Emitted AFTER the disconnect's transaction commits,
	// on success only, and only when that transaction changed something: a consent deletion that
	// deleted the row writes it even when nothing else was revoked. It replaced
	// revoked_consent_grants, which entries already stored keep (#135 decision 6).
	//
	// It accompanies EventDeletedOwnUserConsent or EventDeletedUserConsent rather than replacing
	// it, for the reason EventTerminatedUserSession accompanies EventDeletedUserSession: the
	// deletion event keeps its fields, and is written only when the consent row was deleted, and
	// this is the record of what the disconnect revoked. It advances no generation and ends no
	// session, so the user stays signed in. The access tokens of the revoked grants are refused at
	// once at the auth server's own endpoints and at introspection, since each names its grant
	// (#676 decision 1).
	//
	// Its payload carries user_id, client_id, revoked_code_count and revoked_refresh_token_jtis,
	// plus logged_in_user.
	EventDisconnectedClient = "disconnected_client"
	// EventRevokedPasswordGrants records that turning two-factor authentication on revoked every
	// live password-grant refresh token the user held at every client and recorded their rotation
	// families revoked under two_factor_enabled, so their access tokens are refused at once at the
	// auth server's own endpoints and at introspection (#949 decision 5). Emitted AFTER the
	// enrolment's transaction commits, beside enabled_otp, from both entry points (the Account API
	// and the sign-in setup step), and ONLY when this call moved at least one token from live to
	// revoked: a user with no live password-grant token, or holding only families already revoked
	// earlier, gets no entry. Browser sign-in grants are untouched and no back-channel logout
	// token is sent.
	//
	// Its payload carries user_id, reason (two_factor_enabled), logged_in_user (the caller's
	// subject on the Account API, empty on the sign-in setup step) and revoked_refresh_token_jtis,
	// the tokens this call moved from live to revoked.
	EventRevokedPasswordGrants = "revoked_password_grants"
	// EventRevokedSignOutGrants records that a sign-out with a confirmed id_token_hint revoked the
	// departing client's session-bound grants from the session it signed out of (#135 decision 9):
	// it marked that client's codes from the session not yet redeemed revoked, revoked the
	// session-bound refresh tokens the client holds from it and recorded their rotation families
	// revoked, whether or not other clients share the session. Offline refresh tokens and the other
	// clients' grants are untouched. Emitted AFTER the sign-out's transaction commits, beside
	// EventDeletedUserSessionClient, whenever the sign-out took the client off the session, and also
	// when it found nothing to revoke, so the event attests that the sign-out revoked what it could.
	// The access tokens of the revoked grants are refused at once at the auth server's own endpoints
	// and at introspection, since each names its grant (#676 decision 1).
	//
	// Its payload carries user_id, client_id, user_session_id, session_identifier,
	// revoked_refresh_token_jtis and revoked_code_count, plus logged_in_user, which is empty: no
	// bearer token reaches /auth/logout.
	EventRevokedSignOutGrants = "revoked_sign_out_grants"
	// EventRevokedGrant records that a client ended one of its grants at the revocation endpoint
	// (RFC 7009, #676), by sending the grant's refresh token or an access token carrying its
	// grant_id: the grant's refresh token family was recorded revoked under client_revoked and every
	// member of it revoked, which ends the grant's access tokens at the auth server's own endpoints
	// too. Emitted AFTER the revocation's transaction commits, on success only, and also when the
	// grant had nothing left to move, so the event attests that the client asked and the server
	// acted. A token answered 200 because it was invalid records nothing.
	//
	// It ends no session and advances no generation: the user stays signed in, and their other
	// grants keep working.
	//
	// Its payload carries client_id (the client that revoked, the grant's own), user_id, grant_id
	// (the family's identifier), token_type (access_token or refresh_token, read from the token,
	// never from the hint) and revoked_refresh_token_jtis, the members this call moved, always a
	// list.
	EventRevokedGrant = "revoked_grant"
	// EventRevokedAccessToken records that a client revoked one of its access tokens without a grant
	// at the revocation endpoint (RFC 7009, #676 decision 1): a token of the client credentials grant
	// or the implicit flow, which carries no grant_id, so no refresh token family stands behind it to
	// end. Its jti was stored with its expiry, which refuses the token at the auth server's own
	// endpoints until it expires. Emitted AFTER the jti is stored, and only by the call that stored
	// it: a second revocation of the same token stores nothing and records nothing, as a token
	// answered 200 because it was invalid records nothing.
	//
	// It ends no session and no grant: the user, when there is one, stays signed in.
	//
	// Its payload carries client_id (the client that revoked, the token's own), jti (the token's
	// identifier) and, for a token of the implicit flow, user_id; a client credentials token has no
	// user, and names none.
	EventRevokedAccessToken = "revoked_access_token"
	// EventUpdatedClientIntrospectionResources records a committed save of a client's
	// introspection resources, the resources whose tokens the client may introspect (#676 decision
	// 14), through PUT /api/v1/admin/clients/{id}/introspection-resources. Written once per save,
	// after it commits, as every other client edit is.
	//
	// Payload: client_id; added_resource_ids and removed_resource_ids, the row ids of the resources
	// the save listed and unlisted, each always a list, empty when the save changed nothing on that
	// side; and logged_in_user.
	EventUpdatedClientIntrospectionResources = "updated_client_introspection_resources"
	// EventTokenRevocationRefused records that a client sent the revocation endpoint another
	// client's token and was refused with invalid_grant, RFC 7009 section 2.1's check that the
	// token was issued to the client making the request (#676 decision 8, #949 decision 4). Nothing
	// was revoked.
	//
	// An audit event where a refused client authentication is only a log record, because the token's
	// owner is proven by its signature or its row, and that client's token reached another client.
	// The calling client is proven only when it is confidential: a public caller names itself by
	// client_id alone.
	//
	// The endpoint records at most one per token-owning client per minute window per instance,
	// across callers and token types, so replays cannot write an audit event per request.
	//
	// Its payload carries client_id (the calling client), token_client_id (the client the token was
	// issued to) and token_type (access_token or refresh_token).
	EventTokenRevocationRefused = "token_revocation_refused"
	// EventCrossUserSessionReplaced records that a different user signed in on a browser that was
	// still carrying someone else's session cookie, so that session was ended. The browser reaches
	// that state through prompt=login, through an id_token_hint naming another user, or simply by
	// arriving with a session row that has stopped being valid; in each case the cookie survives
	// the redirect to the login page (#133).
	//
	// It answers WHY, beside the deleted_user_session and terminated_user_session pair for the
	// session that was ended and what its grants authorized, and started_new_user_session for what
	// replaced it. Emitted only after revocation.TerminateUserSessionTx commits, so it never attests to a
	// termination that rolled back.
	//
	// It attests the handover and the ending, and deliberately NOT that a replacement exists: it is
	// written before the new session is created, which can still fail and return a 500.
	// started_new_user_session is the event that attests the replacement, and its absence after
	// this one is how an operator sees a handover that did not complete. Writing this one after the
	// creation instead would leave that failure recorded as a termination with no actor and no
	// reason.
	//
	// Its payload carries user_id (the user who just authenticated), previous_user_id and
	// previous_session_identifier (the session that was ended) and client_id. previous_user_id is the
	// field that makes this event what it is: without it an operator reading the two older events
	// cannot tell a browser changing hands from an administrator ending a session, which is why
	// reusing that pair was rejected. Nothing links them, and they are emitted in that same order
	// by ordinary session housekeeping.
	EventCrossUserSessionReplaced = "cross_user_session_replaced"

	// EventRecoveryCodesCreated records a new set of recovery codes: on first level-2 enrollment
	// (beside enabled_otp) or when a user generates or replaces a set on their Recovery codes
	// page or through the Account API. It carries user_id and, outside sign-in setup,
	// logged_in_user; never a code or its hash. Written after the commit (#257 decision 10).
	EventRecoveryCodesCreated  = "recovery_codes_created"
	EventRecoveryCodesDeleted  = "recovery_codes_deleted"
	EventRecoveryCodesDisabled = "recovery_codes_disabled"
	// EventAuthSuccessRecoveryCode records a recovery code accepted at sign-in in place of an
	// authenticator code, with user_id and remaining, the unused codes left after it (9 down to
	// 0). Never the code or its hash. A recovery sign-in the user did not make means their
	// password and one of their codes are in someone else's hands (#257 decision 10).
	EventAuthSuccessRecoveryCode = "auth_success_recovery_code"
	// EventAuthFailedRecoveryCode records a recovery code refused at sign-in, wrong or already
	// used, with user_id. Its own event rather than EventAuthFailedOTP, so a filter on the
	// authenticator's events does not count recovery codes (#257 decision 10).
	EventAuthFailedRecoveryCode = "auth_failed_recovery_code"
	// EventRecoveryCodeReplayDetected records a refused recovery code that belongs to the user's
	// current set and was already used at sign-in (beside and before that refusal's
	// EventAuthFailedRecoveryCode, with user_id): someone holds a spent code. A code of
	// a replaced set no longer exists, so it is a wrong code (#257 decision 10).
	EventRecoveryCodeReplayDetected = "recovery_code_replay_detected"

	EventEnabledOTP  = "enabled_otp"
	EventDisabledOTP = "disabled_otp"
	// EventSentTestEmail records a test email the mail server accepted, from the SMTP settings or
	// from an email template's editor, with logged_in_user, email_digest, and email_template and
	// language: test and the language it was sent in for the SMTP settings' (#818 decision 13).
	EventSentTestEmail                  = "sent_test_email"
	EventUpdatedUserProfilePicture      = "updated_user_profile_picture"
	EventDeletedUserProfilePicture      = "deleted_user_profile_picture"
	EventUpdatedOwnProfilePicture       = "updated_own_profile_picture"
	EventDeletedOwnProfilePicture       = "deleted_own_profile_picture"
	EventUpdatedClientLogo              = "updated_client_logo"
	EventDeletedClientLogo              = "deleted_client_logo"
	EventGeneratedEmailVerificationCode = "generated_email_verification_code"
	// EventAuthCeremonyMismatch records a step of the authorization flow requested with a
	// ceremony id the browser does not hold while it holds others, or with none: a form submitted
	// with its ceremonyId field, or a page loaded with the ceremony query parameter, from a
	// ceremony that has finished, been pushed out by newer sign-ins, or was never this browser's.
	// The request is refused with a 400 and the ceremonies the browser holds are left alone (#79
	// for the forms, #246 and #437 for the pages). Its details describe the ceremony the browser
	// most recently wrote (#246 decision 5).
	//
	// Ordinary in a browser the user runs two authorizations in, so a row on its own is not an
	// attack. A run of them against one client is worth looking at: this is the event that
	// fires when a page tries to act on an authorization request its user never saw.
	EventAuthCeremonyMismatch = "auth_ceremony_mismatch"

	// The three refusals at /auth/issue, one per fact the last step re-establishes before it
	// mints anything. Each is the proof that an administrator's action reached a ceremony
	// already in flight: the consent screen has no time bound, so a session can time out, a
	// permission can be revoked and a callback can be deregistered while it is on screen, and
	// without these the operator has no way to ask whether the removal stopped anything (#241).

	// EventIssuanceRefusedSessionInvalid records a ceremony refused at /auth/issue because the
	// session it authenticated under is no longer within its idle timeout or its maximum
	// lifetime. It attests that check alone: a session that resolves to another user, or that
	// is gone from the database entirely, is refused by the older ownership and liveness tests
	// beside it and writes no audit row.
	EventIssuanceRefusedSessionInvalid = "issuance_refused_session_invalid"

	// EventIssuanceRefusedScopeDenied records a ceremony refused at /auth/issue because
	// re-filtering the scope against the user's live permissions left nothing to grant (empty or
	// offline_access alone, #903). A filter that merely narrows the set issues the narrowed grant
	// and writes no row: the client is told what it got through the response's scope parameter.
	EventIssuanceRefusedScopeDenied = "issuance_refused_scope_denied"

	// EventIssuanceRefusedRedirectURI records a ceremony refused at /auth/issue because the
	// redirect URI it would answer at is no longer registered on the client. It is the one of
	// the three whose refusal reaches the client with nothing at all, not even an error: the
	// destination is exactly what this server may no longer navigate a browser to.
	EventIssuanceRefusedRedirectURI = "issuance_refused_redirect_uri"

	// EventRedemptionRefusedRedirectURI records an authorization code exchange refused at the
	// token endpoint because the redirect URI recorded on the code is no longer registered on
	// the client. It is the same fact as EventIssuanceRefusedRedirectURI arriving one step
	// later, and it exists because a code minted a second before the deregistration would
	// otherwise stay redeemable for the rest of its 60 second life (#241 decision 5).
	//
	// It attests that check alone. A request whose submitted redirect_uri merely differs from
	// the one on the code is a different refusal, answered generically much earlier in the
	// arm, and writes no row: this event means the registration was withdrawn, not that the
	// caller sent the wrong value.
	//
	// The row carries the code's user_id and client_id alongside the request's
	// client_identifier. The check sits below client authentication and PKCE, so
	// whoever produced it had proved possession, which makes it either an administrator
	// rotating a callback inside the window or a grant being redeemed after its destination
	// was deliberately pulled.
	EventRedemptionRefusedRedirectURI = "redemption_refused_redirect_uri"

	// EventAdministratorChangeRefused records an admin API request the administrative policy
	// refused: a token without authserver:manage reaching for what only manage may do, which
	// is creating an administrator, changing one, or changing what reaches one. One row per
	// refused request, written before the 403 MANAGE_SCOPE_REQUIRED is answered, so an
	// integration retrying writes one per attempt, which is right for an attempted administrative
	// act. The route gate's own INSUFFICIENT_SCOPE refusals write none (#402 decision 5).
	//
	// Payload: logged_in_user, the token's sub; method and route, the route pattern rather than the
	// path; ceiling, the one that refused it (grant is granting or revoking an administrative
	// permission); target_kind and target_id, where the request has a target, and user_id beside
	// them when the target is a user (#780 decision 5); and, when applicable, permission_ids,
	// group_ids, role_ids, resource_ids and fields naming the administrative holdings or settings
	// whose change caused the refusal.
	EventAdministratorChangeRefused = "administrator_change_refused"

	// EventAdministrativePermissionChanged records a committed change to who is an administrator:
	// an administrative permission granted to or revoked from a user, a group, a client or a role,
	// a role containing one given to or taken from a user, a group or a client, a user or client
	// joining or leaving a group that holds one (directly or through a role), or deleting an
	// administrative group or role. It is written after the write's own records
	// (added_user_permission and its siblings, updated_client_permissions, added_role_permission,
	// added_user_role and its siblings, user_added_to_group, user_removed_from_group,
	// client_added_to_group, client_removed_from_group, deleted_group, deleted_role), never
	// instead of them, so one filter or one alert rule sees every such change and a filter on those
	// still sees every grant. Deleting an administrator user or client keeps its own deletion
	// record and writes none of these (#402 decision 6, #1116 decision 23, #1120 decision 15).
	//
	// Payload: change, granted or revoked; target_kind and target_id, the user, group, client or
	// role; user_id, when the target is a user (#780 decision 5); permission_identifiers, the
	// administrative permissions granted or revoked, as resource:permission; group_id, for a
	// membership change, the group joined or left; role_id, when a role was given or taken;
	// role_ids, when a group gives an administrative permission through roles (on a membership
	// change or administrative group deletion); user_count and client_count, when target_kind is
	// group or role (plus group_count when target_kind is role); and logged_in_user, or command
	// for the `recover` subcommand's grant (#498). A permission save writes at most one per
	// direction, a membership change one per administrative group, a role assignment one per
	// administrative role, and an administrative group or role deletion one revocation.
	EventAdministrativePermissionChanged = "administrative_permission_changed"

	// EventAdministrativeScopeRefused records an administrative authserver scope refused because
	// the client asking for it on a user's behalf is not allowed to request one: neither the admin
	// console's client nor a client an operator has allowed (#499 decision 9). It is written once
	// someone has authenticated: at /auth/issue, at the token endpoint's authorization code, refresh
	// token and password grants once the client has authenticated, and at /auth/authorize when the
	// browser holds a valid session, prompt=none included, which is the crafted link reaching a
	// signed-in user. A refusal at /auth/authorize with no valid session, or parked behind the
	// sign-in, writes a Warn record instead, because that endpoint is unauthenticated and its
	// per-address limit applies only while the rate limiter switch is on.
	//
	// Payload: client_id and client_identifier, the client refused; scopes, the administrative scopes
	// it asked for, as resource:permission; checkpoint, authorize, issue, authorization_code,
	// refresh_token or password; and user_id, the user the scope was asked for.
	EventAdministrativeScopeRefused = "administrative_scope_refused"

	// EventUpdatedClientAdministrativeScopes records a client's allowance to request the
	// administrative authserver scopes switched through PUT
	// /api/v1/admin/clients/{id}/administrative-scopes, which only authserver:manage may do. It is
	// written after the write, once per switch, including a switch to the value already stored. An
	// allowed client is an administrator client, so an alert on who is an administrator watches
	// this beside administrative_permission_changed (#499 decision 9).
	//
	// Payload: client_id and client_identifier, the client switched; allowed, the new value; and
	// logged_in_user.
	EventUpdatedClientAdministrativeScopes = "updated_client_administrative_scopes"

	// EventUpdatedClientTrustedFirstParty records a client's Trusted First-Party switch toggled
	// through PUT /api/v1/admin/clients/{id}/trusted-first-party, which only authserver:manage may
	// do (#1278). Written after the transaction commits, once per switch. A Trusted First-Party
	// client falls under the administrator target ceiling, so alerts on privileged clients watch
	// this beside updated_client_administrative_scopes.
	//
	// Payload: client_id and client_identifier, the client switched; trusted_first_party, the new
	// value; and logged_in_user.
	EventUpdatedClientTrustedFirstParty = "updated_client_trusted_first_party"

	// EventExportedUserData records an administrator's export of a user's data through GET
	// /api/v1/admin/users/{id}/export (#781 decision 8). It is written once the answer has been
	// sent, whether or not the caller received all of it, since the data has left the server
	// either way; a refused or failed export writes nothing. A user's download of their own data is
	// exported_own_user_data, so an alert on every download watches both.
	//
	// Payload: user_id, the user exported, and logged_in_user, the subject of the token that asked.
	EventExportedUserData = "exported_user_data"

	// EventExportedOwnUserData records a user's download of their own data from /account/data or
	// through GET /api/v1/account/export (#782 decision 4, #1276), beside an administrator's
	// exported_user_data. It is
	// written as that one is: once the answer has been sent, whether or not the caller received all
	// of it, and never for a refused or failed download.
	//
	// Payload: user_id, the user, and logged_in_user, their subject.
	EventExportedOwnUserData = "exported_own_user_data"

	// EventViewedClientSecret records a read of a client's secret through GET
	// /api/v1/admin/clients/{id}/secret, the one route that answers one, decrypted. Only a read
	// that disclosed a secret writes it: a client holding none is answered an empty one and
	// records nothing (#402 decision 8, #403).
	//
	// Payload: client_id and client_identifier, the client whose secret was read, and logged_in_user.
	EventViewedClientSecret = "viewed_client_secret"

	// EventUpdatedPostLogoutRedirectURIs records a successful save of a client's sign-out
	// redirect URIs through PUT /api/v1/admin/clients/{id}/post-logout-redirect-uris (with
	// client_id and logged_in_user, emitted even when the saved list is unchanged, #147 decision
	// 5), or an addition of the admin console's sign-out address by
	// `recover --register-admin-console-uris` (with client_id and command, emitted only when the
	// address was missing, #738 decision 6).
	EventUpdatedPostLogoutRedirectURIs = "updated_post_logout_redirect_uris"

	// EventUpdatedAccountReturnURIs records a successful save of a client's Account return URIs
	// through PUT /api/v1/admin/clients/{id}/account-return-uris (with client_id and
	// logged_in_user, emitted even when the saved list is unchanged, #1275), or an addition of
	// the admin console's Account return URI by `recover --register-admin-console-uris` (with
	// command recovery.Actor) or auth server startup seeding (with command recovery.StartupActor, #1277).
	EventUpdatedAccountReturnURIs = "updated_account_return_uris"

	// EventUpdatedClientBackchannelLogout records an administrator's save of a client's
	// back-channel logout URI and whether it requires the session identifier, through PUT
	// /api/v1/admin/clients/{id}/backchannel-logout, written once the save has committed (#784
	// decision 9). A save that would set or change the URI without authserver:manage is refused
	// and writes administrator_change_refused instead (#784 decision 15).
	//
	// Payload: client_id, the client saved, and logged_in_user.
	EventUpdatedClientBackchannelLogout = "updated_client_backchannel_logout"
	// EventUpdatedClientDPoP records an administrator's save of a client's "Require DPoP for token
	// requests", on or off, through PUT /api/v1/admin/clients/{id}/dpop, written once the save has
	// committed, for every call to the route, even one that keeps the value it had (#42 decision 12).
	//
	// Payload: client_id, client_identifier, dpop_bound_access_tokens (the value saved) and
	// logged_in_user.
	EventUpdatedClientDPoP = "updated_client_dpop"
	// EventUpdatedClientBrand records an administrator's change of a client's brand through PUT
	// /api/v1/admin/clients/{id}/brand, written once the change has committed; an assignment that
	// changes nothing writes none (#812 decision 2).
	//
	// Payload: client_id, client_identifier, brand_id and brand_name (the brand given; both left
	// out when the client goes back to the default brand) and logged_in_user.
	EventUpdatedClientBrand = "updated_client_brand"
	// EventSentLogoutToken records one delivery of a logout token to an app's back-channel logout
	// URI, written when the delivery finishes, after the end of the session it tells of has
	// committed (#784 decision 8). It is the record that an app was told that this user's session
	// ended, and how it answered. A delivery dropped for its job budget never ran and writes none.
	//
	// Payload: client_id, user_id, session_identifier (empty for a token about every session of the
	// user), jti (the token's), outcome (delivered, refused, failed, blocked or skipped) and attempts.
	EventSentLogoutToken = "sent_logout_token" //nolint:gosec // G101: an audit event name, not a credential
)

// The reason field of EventDeletedUserSession, one value per cause, which every row of that event
// carries beside user_session_id and logged_in_user (#564 decision 7). Stored data like the event
// names: a consumer filters on these strings, so a value here cannot change.
const (
	// DeletedUserSessionReplacedBySignIn is the session the browser's cookie named, which a sign-in
	// at /auth/completed that started a new session replaced. A row that is also a same-device
	// match is reported once, with this reason.
	DeletedUserSessionReplacedBySignIn = "replaced_by_sign_in"
	// DeletedUserSessionSameDevice is another session of the user from the same device, which that
	// sign-in's sweep removed.
	DeletedUserSessionSameDevice = "same_device"
	// DeletedUserSessionSessionCap is another session of the user that the same sign-in ended to
	// keep the user within the per-user session cap, after the two above: an expired one first, then
	// the least recently accessed (#564 decision 5).
	DeletedUserSessionSessionCap = "session_cap"
	// DeletedUserSessionReplacedByOtherUser is another user's session, ended because a different
	// user signed in on the browser carrying it.
	DeletedUserSessionReplacedByOtherUser = "replaced_by_other_user"
	// DeletedUserSessionSignedOut is the session a user ended by signing out at /auth/logout.
	DeletedUserSessionSignedOut = "signed_out"
	// DeletedUserSessionEndedByUser is a session its user ended through the account API.
	DeletedUserSessionEndedByUser = "ended_by_user"
	// DeletedUserSessionEndedByAdministrator is a session an administrator ended through the admin
	// API.
	DeletedUserSessionEndedByAdministrator = "ended_by_administrator"
)

// The reason field of EventAuthFailedOTP, written when the submitted code matched the step after
// the accepted window (and no accepted step). Stored data like the event names: a consumer filters
// on these strings, so a value here cannot change.
const (
	// AuthFailedOTPClockAhead records that a refused authenticator code matched the time step
	// after the server's current one, which a fast clock produces and one guess in a million lands
	// on (#142, #950). Against a stored authenticator at sign-in, it is answered, charged and
	// counted as any wrong code; while setting up an authenticator, it is answered with the clock
	// message and spends no failure budget.
	AuthFailedOTPClockAhead = "clock_ahead"
)

// The reason field of EventRateLimitExceeded, written when a capped per-identifier limiter refuses
// an uncounted identifier because its current window is full. Stored data like the event names: a
// consumer filters on these strings, so a value here cannot change.
const (
	// RateLimitExceededLimiterFull records that a capped per-identifier limiter (forgot_pwd_email or
	// register_email) already holds its per-window entry cap (100,000 distinct identifiers) and
	// refused a request for an identifier not yet counted in the current window (#950 decision 5).
	RateLimitExceededLimiterFull = "limiter_full"
)

// The actor_source field of remembered-browser audit events (#1170 decision 12, #1172 decision 9).
// Stored data like the event names: consumers filter on these exact strings, so values here cannot
// change.
const (
	// RememberedBrowserActorSourceSelf identifies a self-service action on the auth server's account pages or the Account API.
	RememberedBrowserActorSourceSelf = "self"
	// RememberedBrowserActorSourceAdministrator identifies a user-bound Admin API action, even
	// when the administrator acts on their own account.
	RememberedBrowserActorSourceAdministrator = "administrator"
	// RememberedBrowserActorSourceClient identifies a machine grant (client credentials token).
	RememberedBrowserActorSourceClient = "client"
	// RememberedBrowserActorSourceRecoveryCommand identifies the `recover` CLI subcommand.
	RememberedBrowserActorSourceRecoveryCommand = "recovery_command"
	// RememberedBrowserActorSourcePasswordReset identifies a tokenless password reset flow.
	RememberedBrowserActorSourcePasswordReset = "password_reset"
	// RememberedBrowserActorSourceSignIn identifies a tokenless browser sign-in flow, including
	// opt-in creation, new skip use, replacement, and cap eviction.
	RememberedBrowserActorSourceSignIn = "sign_in"
)

// The actor_source field of updated_sign_in_methods_settings audit events (#1110 decision 7).
// Stored data like the event names: consumers filter on these exact strings, so values here cannot
// change.
const (
	// SignInMethodsActorSourceAdministrator identifies a user-bound Admin API save.
	SignInMethodsActorSourceAdministrator = RememberedBrowserActorSourceAdministrator
	// SignInMethodsActorSourceClient identifies a machine-grant (client credentials) Admin API save.
	SignInMethodsActorSourceClient = RememberedBrowserActorSourceClient
	// SignInMethodsActorSourceRecoveryCommand identifies `recover --reset-sign-in-methods`.
	SignInMethodsActorSourceRecoveryCommand = RememberedBrowserActorSourceRecoveryCommand
)

// The reason field of remembered-browser audit events (#1170 decisions 5 and 12, #1172 decision 9).
// Stored data like the event names: consumers filter on these exact strings, so values here cannot
// change.
const (
	// RememberedBrowserReasonOptIn is the reason for EventRememberedBrowserCreated.
	RememberedBrowserReasonOptIn = "opt_in"
	// RememberedBrowserReasonCodeSkipped is the reason for EventRememberedBrowserUsed.
	RememberedBrowserReasonCodeSkipped = "code_skipped"
	// RememberedBrowserReasonPolicyShortened is the reason for EventRememberedBrowserExpiryShortened.
	RememberedBrowserReasonPolicyShortened = "policy_shortened"

	// Reasons for EventRememberedBrowserForgotten:

	RememberedBrowserReasonForgotten            = "forgotten"
	RememberedBrowserReasonForgottenAll         = "forgotten_all"
	RememberedBrowserReasonReplaced             = "replaced"
	RememberedBrowserReasonEvicted              = "evicted"
	RememberedBrowserReasonPolicyDisabled       = "policy_disabled"
	RememberedBrowserReasonPasswordChange       = "password_change"
	RememberedBrowserReasonPasswordReset        = "password_reset"
	RememberedBrowserReasonAdminPasswordSet     = "admin_password_set"
	RememberedBrowserReasonAccountDisabled      = "account_disabled"
	RememberedBrowserReasonRecoveryCommand      = "recovery_command"
	RememberedBrowserReasonAuthenticatorRemoved = "authenticator_removed"
	RememberedBrowserReasonAccountDeleted       = "account_deleted"
)

// EventTypes returns the canonical list of audit event names, which the admin console's
// filter dropdown is built from. It returns a copy, so a caller changing the slice it got changes
// no later answer (#433).
func EventTypes() []string {
	return slices.Clone(auditEventTypes)
}

// auditEventTypes is the catalog EventTypes copies, sorted by identifier: the admin API's
// event-types operation says so in openapi.yaml, and TestEventTypes_Alphabetical here and the
// integration tier's api_audit_event_types_test.go, which compares the response with EventTypes in
// order, hold it.
var auditEventTypes = []string{
	EventAcceptedLegalDocument,
	EventActivatedAccount,
	EventAddedClientRole,
	EventAddedGroupAttribute,
	EventAddedGroupPermission,
	EventAddedGroupRole,
	EventAddedRolePermission,
	EventAddedUserAttribute,
	EventAddedUserPermission,
	EventAddedUserRole,
	EventAdministrativePermissionChanged,
	EventAdministrativeScopeRefused,
	EventAdministratorChangeRefused,
	EventAuthCeremonyMismatch,
	EventAuthCodeReuseDetected,
	EventAuthFailedOTP,
	EventAuthFailedPwd,
	EventAuthFailedRecoveryCode,
	EventAuthSuccessOTP,
	EventAuthSuccessPwd,
	EventAuthSuccessRecoveryCode,
	EventBumpedUserSession,
	EventCancelledAdminConsoleClientSecretRotation,
	EventCancelledOwnEmailChange,
	EventChangedPassword,
	EventClientAddedToGroup,
	EventClientRemovedFromGroup,
	EventCompletedAdminConsoleClientSecretRotation,
	EventCreatedAuthCode,
	EventCreatedBrand,
	EventCreatedClient,
	EventCreatedGroup,
	EventCreatedLegalDocument,
	EventCreatedResource,
	EventCreatedRole,
	EventCreatedUser,
	EventCrossUserSessionReplaced,
	EventDeclinedLegalDocuments,
	EventDeletedBrand,
	EventDeletedClient,
	EventDeletedClientLogo,
	EventDeletedClientRole,
	EventDeletedGroup,
	EventDeleteGroupAttribute,
	EventDeletedGroupPermission,
	EventDeletedGroupRole,
	EventDeletedLegalDocument,
	EventDeletedOwnAccount,
	EventDeletedOwnProfilePicture,
	EventDeletedOwnUserConsent,
	EventDeletedResource,
	EventDeletedRole,
	EventDeletedRolePermission,
	EventDeletedUser,
	EventDeleteUserAttribute,
	EventDeletedUserConsent,
	EventDeletedUserPermission,
	EventDeletedUserProfilePicture,
	EventDeletedUserRole,
	EventDeletedUserSession,
	EventDeletedUserSessionClient,
	EventDisabledOTP,
	EventDisconnectedClient,
	EventDynamicClientRegistration,
	EventEnabledOTP,
	EventExportedOwnUserData,
	EventExportedUserData,
	EventFailedAccountActivationCode,
	EventFailedEmailVerificationCode,
	EventFailedResetPasswordCode,
	EventGeneratedEmailVerificationCode,
	EventIssuanceRefusedRedirectURI,
	EventIssuanceRefusedScopeDenied,
	EventIssuanceRefusedSessionInvalid,
	EventLogout,
	EventOTPAuthenticatorDisabled,
	EventOTPCodeReplayDetected,
	EventPreparedAdminConsoleClientSecretRotation,
	EventPublishedLegalDocument,
	EventRateLimitExceeded,
	EventRecoveryCodeReplayDetected,
	EventRecoveryCodesCreated,
	EventRecoveryCodesDeleted,
	EventRecoveryCodesDisabled,
	EventRedemptionRefusedRedirectURI,
	EventReencryptedStoredSecrets,
	EventRefreshTokenReplayDetected,
	EventRememberedBrowserCreated,
	EventRememberedBrowserExpiryShortened,
	EventRememberedBrowserForgotten,
	EventRememberedBrowserUsed,
	EventRequestedOwnEmailChange,
	EventRequestedPasswordReset,
	EventRequestedRegistration,
	EventResetEmailTemplate,
	EventRestoredLegalDocument,
	EventRetiredLegalDocument,
	EventRevokedAccessToken,
	EventRevokedClientGrants,
	EventRevokedGrant,
	EventRevokedKey,
	EventRevokedPasswordGrants,
	EventRevokedSignOutGrants,
	EventRevokedUserAuthState,
	EventROPCAuthFailed,
	EventRotatedKeys,
	EventSavedConsent,
	EventSentEmailVerificationMessage,
	EventSentLogoutToken,
	EventSentTestEmail,
	EventStartedNewUserSession,
	EventTerminatedUserSession,
	EventTokenIssuedAuthorizationCodeResponse,
	EventTokenIssuedClientCredentialsResponse,
	EventTokenIssuedImplicitResponse,
	EventTokenIssuedRefreshTokenResponse,
	EventTokenIssuedROPCResponse,
	EventTokenRevocationRefused,
	EventTokenScopeDenied,
	EventUpdatedAccountReturnURIs,
	EventUpdatedAuditLogsSettings,
	EventUpdatedBrand,
	EventUpdatedClientAdministrativeScopes,
	EventUpdatedClientAuthentication,
	EventUpdatedClientBackchannelLogout,
	EventUpdatedClientBrand,
	EventUpdatedClientDPoP,
	EventUpdatedClientIntrospectionResources,
	EventUpdatedClientLogo,
	EventUpdatedClientOAuth2Flows,
	EventUpdatedClientPermissions,
	EventUpdatedClientSettings,
	EventUpdatedClientTokens,
	EventUpdatedClientTrustedFirstParty,
	EventUpdatedDefaultBrand,
	EventUpdatedEmailTemplate,
	EventUpdatedGeneralSettings,
	EventUpdatedGroup,
	EventUpdatedGroupAttribute,
	EventUpdatedLegalDocumentApps,
	EventUpdatedLegalDocumentDraft,
	EventUpdatedNewUserDefaults,
	EventUpdatedOwnAddress,
	EventUpdatedOwnEmail,
	EventUpdatedOwnPhone,
	EventUpdatedOwnProfile,
	EventUpdatedOwnProfilePicture,
	EventUpdatedOwnUsername,
	EventUpdatedPostLogoutRedirectURIs,
	EventUpdatedRedirectURIs,
	EventUpdatedRememberBrowserSettings,
	EventUpdatedResource,
	EventUpdatedResourcePermissions,
	EventUpdatedRole,
	EventUpdatedSessionsSettings,
	EventUpdatedSignInIdentifier,
	EventUpdatedSignInMethodsSettings,
	EventUpdatedSMTPSettings,
	EventUpdatedTokensSettings,
	EventUpdatedTurnstileSettings,
	EventUpdatedUserAddress,
	EventUpdatedUserAttribute,
	EventUpdatedUserAuthentication,
	EventUpdatedUserDetails,
	EventUpdatedUserEmail,
	EventUpdatedUserPhone,
	EventUpdatedUserProfile,
	EventUpdatedUserProfilePicture,
	EventUpdatedWebOrigins,
	EventUploadedBrandAsset,
	EventUserAddedToGroup,
	EventUserDisabled,
	EventUserRemovedFromGroup,
	EventVerifiedEmail,
	EventViewedClientSecret,
}
