package record

import (
	"database/sql"
	"strings"

	"github.com/leodip/goiabada/core/identity"
)

const (
	AdminTrust         = "trust"
	AdminVerifyAtEntry = "entry"
	AdminSelective     = "selective"
)

func ValidAdminVerification(policy string) bool {
	return policy == AdminTrust || policy == AdminVerifyAtEntry || policy == AdminSelective
}

// Settings is the one settings row. No field carries its ui_theme column: a brand is the look
// now, and the column stays unread for the previous release until #823 drops it. Only the inserts
// name it, with the empty value (#810 decision 2).
type Settings struct {
	ID int64 `db:"id" fieldtag:"pk"`
	// CreatedAt is when the row was inserted. It is tagged dont-update so UpdateSettings never
	// writes it (#407): the insert writes it once, and a save written from any copy of the row,
	// a zero one included, must not move it.
	CreatedAt                                 sql.NullTime   `db:"created_at" fieldtag:"dont-update"`
	UpdatedAt                                 sql.NullTime   `db:"updated_at"`
	AppName                                   string         `db:"app_name"`
	Issuer                                    string         `db:"issuer"`
	PasswordPolicy                            PasswordPolicy `db:"password_policy"`
	SelfRegistrationEnabled                   bool           `db:"self_registration_enabled"`
	SelfRegistrationRequiresEmailVerification bool           `db:"self_registration_requires_email_verification"`
	TokenExpirationInSeconds                  int            `db:"token_expiration_in_seconds"`
	RefreshTokenOfflineIdleTimeoutInSeconds   int            `db:"refresh_token_offline_idle_timeout_in_seconds"`
	RefreshTokenOfflineMaxLifetimeInSeconds   int            `db:"refresh_token_offline_max_lifetime_in_seconds"`
	UserSessionIdleTimeoutInSeconds           int            `db:"user_session_idle_timeout_in_seconds"`
	UserSessionMaxLifetimeInSeconds           int            `db:"user_session_max_lifetime_in_seconds"`
	IncludeOpenIDConnectClaimsInAccessToken   bool           `db:"include_open_id_connect_claims_in_access_token"`
	IncludeOpenIDConnectClaimsInIDToken       bool           `db:"include_open_id_connect_claims_in_id_token"`
	// MaxUserSessionsPerUser is how many sessions one user may hold, from 0 to 1000, 0 meaning no
	// limit (#564). Migration 000063 gives an existing installation 20, the seed's value.
	MaxUserSessionsPerUser int `db:"max_user_sessions_per_user"`
	// KeepSignedIn is whether the signed-in cookie outlives the browser: always, ask (each
	// non-administrator chooses after sign-in) or never (#743, #1167). Migration 000081 gives an
	// existing installation ask, the seed's value.
	KeepSignedIn KeepSignedIn `db:"keep_signed_in"`
	// KeepSignedInIdleTimeoutInSeconds and KeepSignedInMaxLifetimeInSeconds are the idle timeout
	// and maximum lifetime for sessions whose user chose Yes to stay signed in under Let each user
	// choose (#1107 decision 4, #1167). A new deployment starts with 604800 (7 days) and 2592000 (30 days);
	// migration 000102 sets an existing row equal to its own regular idle timeout and maximum lifetime.
	KeepSignedInIdleTimeoutInSeconds int `db:"keep_signed_in_idle_timeout_in_seconds"`
	KeepSignedInMaxLifetimeInSeconds int `db:"keep_signed_in_max_lifetime_in_seconds"`
	// RememberBrowserEnabled and RememberBrowserLifetimeDays store the deployment's remembered
	// browser policy (#1168 decision 2). A new deployment is seeded with true and 30 days, and
	// migration 000110 backfills existing rows to the same defaults. Lifetime bounds (1-90 days)
	// are enforced in the application rather than by a database constraint so low-level writers
	// of zero-valued settings continue to work.
	RememberBrowserEnabled      bool   `db:"remember_browser_enabled"`
	RememberBrowserLifetimeDays int    `db:"remember_browser_lifetime_days"`
	AdminVerification           string `db:"admin_verification"`
	// SignInMethodsLevel1 and SignInMethodsLevel2 store the deployment's ordered primary sign-in
	// method identifiers for each level as JSON arrays of strings (#1110 decision 2). Fresh
	// deployments seed ["pwd"] and ["otp"], and migration 000114 backfills existing rows to the
	// same defaults. Stored as raw text so unrelated settings writes preserve both byte for byte
	// and reads never rewrite stored values.
	SignInMethodsLevel1 string `db:"sign_in_methods_level_1"`
	SignInMethodsLevel2 string `db:"sign_in_methods_level_2"`
	SignInIdentifier    string `db:"sign_in_identifier"`
	EmailCollection     string `db:"email_collection"`
	// AccountDeletionEnabled is whether users may delete their own account from their account
	// pages (#783). Administrators delete any user whatever it says. Migration 000083 turns it on
	// for an existing installation, as the seed does for a new one.
	AccountDeletionEnabled bool `db:"account_deletion_enabled"`
	// AccountHubEnabled is whether authserver's /account Account Hub and direct (non-client-launched)
	// single-card visits are enabled (#1276). Client-launched cards and /account/deleted stay
	// available regardless of this setting. Migration 000119 turns it on for an existing installation,
	// as the seed does for a new one.
	AccountHubEnabled bool `db:"account_hub_enabled"`
	// AESEncryptionKeyLegacy is the data key as historically stored in the DB.
	// The key now comes from the environment ((*config.Config).DataKeys, issue
	// #83). Do NOT use it for encrypt/decrypt at runtime.
	//
	// A fresh install writes an empty slice, and 1.6.x blanked the column on
	// databases it converted; a database upgraded past 1.6.x without running
	// 1.6.x may still hold its old raw key bytes here. Ordinary settings reads
	// load the column's bytes into this field, though nothing uses its value;
	// all encryption and decryption use the environment key.
	//
	// The field and the column stay because aes_encryption_key is NOT NULL with
	// no default on all four engines. UpdateSettings omits the column from its
	// SQL (so a driver reading an empty value back as nil cannot turn a settings
	// update into a NULL write), and the dont-update tag records this contract
	// for the mapping test. Only an insert writes this column, and
	// ReencryptStoredSecrets leaves it alone (held by
	// TestReencryptStoredSecrets_LeavesSettingsAESEncryptionKeyAlone).
	AESEncryptionKeyLegacy []byte `db:"aes_encryption_key" fieldtag:"dont-update"`
	SMTPHost               string `db:"smtp_host"`
	SMTPPort               int    `db:"smtp_port"`
	SMTPUsername           string `db:"smtp_username"`
	SMTPPasswordEncrypted  []byte `db:"smtp_password_encrypted"`
	SMTPFromName           string `db:"smtp_from_name"`
	SMTPFromEmail          string `db:"smtp_from_email"`
	SMTPEncryption         string `db:"smtp_encryption"`
	SMTPEnabled            bool   `db:"smtp_enabled"`

	// The Cloudflare Turnstile challenge on the sign-in, forgot-password and registration forms
	// (#642). One switch covers the three forms, off by default. The site key is public, carried by
	// the forms' widget; the secret key is sealed under the data key as the SMTP password is, joins
	// the columns a data-key rotation re-encrypts, and the admin API answers only whether one is
	// stored.
	TurnstileEnabled            bool   `db:"turnstile_enabled"`
	TurnstileSiteKey            string `db:"turnstile_site_key"`
	TurnstileSecretKeyEncrypted []byte `db:"turnstile_secret_key_encrypted"`

	// Dynamic Client Registration (RFC 7591)
	DynamicClientRegistrationEnabled bool `db:"dynamic_client_registration_enabled"`

	// PKCE (Proof Key for Code Exchange) Configuration
	// When true, PKCE is required for all authorization code flows (OAuth 2.1 recommendation)
	// Individual clients can override this setting
	PKCERequired bool `db:"pkce_required"`

	// Implicit Flow Configuration
	// SECURITY NOTE: Implicit flow is deprecated in OAuth 2.1.
	// Access tokens in URI fragments can leak via browser history and Referer headers.
	// Authorization Code with PKCE should be used for all new applications.
	// When true, implicit flow (response_type=token, id_token, id_token token) is allowed server-wide
	// Individual clients can override this setting
	ImplicitFlowEnabled bool `db:"implicit_flow_enabled"`

	// Resource Owner Password Credentials (ROPC) Flow Configuration
	// RFC 6749 Section 4.3
	// SECURITY NOTE: ROPC is deprecated in OAuth 2.1 due to credential exposure risks.
	// When true, grant_type=password is allowed at the token endpoint server-wide
	// Individual clients can override this setting
	ResourceOwnerPasswordCredentialsEnabled bool `db:"resource_owner_password_credentials_enabled"`

	// Audit Log Console Output
	// When true, audit events are written to the console via slog
	AuditLogsInConsoleEnabled bool `db:"audit_logs_in_console_enabled"`

	// Audit Log Database Persistence
	// When true, audit events are persisted to the audit_logs table
	AuditLogsInDatabaseEnabled bool `db:"audit_logs_in_database_enabled"`

	// Number of days to retain audit logs in the database (0 = infinite retention)
	AuditLogRetentionDays int `db:"audit_log_retention_days"`

	// LastCleanupAt is when the background cleanup task last claimed a run.
	//
	// It is both the schedule and the cross-instance lock: an instance claims the
	// next run with a conditional UPDATE on this column (see
	// Database.TryClaimCleanupRun), so exactly one instance runs the cleanup per
	// interval no matter how many are deployed, and the schedule follows wall
	// clock rather than a single process's uptime.
	//
	// It is tagged dont-update so UpdateSettings never writes it (#407): the
	// column is coordination state, not settings data, and a settings save
	// writes the whole row back from the request-start snapshot, which would
	// reset a live claim and let a second instance claim a sweep already
	// running. The one writer, TryClaimCleanupRun, assigns the column directly
	// and is unaffected by the tag, the same reasoning AESEncryptionKeyLegacy
	// carries above.
	LastCleanupAt sql.NullTime `db:"last_cleanup_at" fieldtag:"dont-update"`

	// DefaultBrandID is the default brand's id, a foreign key to brands, so the engine refuses
	// deleting the brand it points at (#810 decision 1). It is nullable only because SQLite cannot
	// add a foreign-key column otherwise: migration 000089 and the first start's seed fill it, and
	// nothing clears it.
	//
	// It is tagged dont-update so UpdateSettings never writes it: a settings save writes the row
	// back from a copy read before it, which would move the default back to the brand that copy
	// named, and SQL Server re-checks a foreign key whose column an UPDATE names, taking a shared
	// lock on the brand on every settings save. The one writer after the insert is MakeBrandDefault,
	// under the settings row's lock.
	DefaultBrandID sql.NullInt64 `db:"default_brand_id" fieldtag:"dont-update"`
}

// IsSelfRegistrationAvailable says whether a visitor may register: self-registration on, and either
// verification off or email (SMTP) on. With verification required and email off no activation link
// can reach anyone, so registration is unavailable rather than falling back to creating an
// unverified account, which is the opposite of what the setting asks for (#526 decision 2). One
// definition, read by the registration form, page and submission alike, and by every page that
// links to it, so no page links to a form that answers not-found.
//
// It governs registering only. An activation link already mailed needs no mail to follow, so the
// activation pages ask for SelfRegistrationEnabled alone.
func (s *Settings) IsSelfRegistrationAvailable() bool {
	return s.SelfRegistrationEnabled && s.SignupCompatible(s.Identity()) && (!s.SelfRegistrationRequiresEmailVerification || s.SMTPEnabled)
}

// SessionIsKept reports whether session currently uses the kept-signed-in lifetimes under s:
// the deployment's mode is KeepSignedInAsk (Let each user choose) and the session's last password
// entry answered Yes to stay signed in (#1107 decisions 3 and 8, #1167).
func (s *Settings) SessionIsKept(session *UserSession) bool {
	return s != nil && s.KeepSignedIn == KeepSignedInAsk && session != nil && session.KeepSignedIn
}

// UserSessionLifetimes returns the idle timeout and maximum lifetime, in seconds, that apply to a
// user session under s. Every place that judges a session or derives a token's lifetime from one
// asks this rule so they cannot disagree.
//
// While s.SessionIsKept(session) holds, the session takes the kept pair (#1107 decision 3). Under
// every other mode, for a session that answered No, or for a nil session, it returns the regular pair.
// Nil settings return (0, 0).
func (s *Settings) UserSessionLifetimes(session *UserSession) (idleTimeoutInSeconds, maxLifetimeInSeconds int) {
	if s == nil {
		return 0, 0
	}
	if s.SessionIsKept(session) {
		return s.KeepSignedInIdleTimeoutInSeconds, s.KeepSignedInMaxLifetimeInSeconds
	}
	return s.UserSessionIdleTimeoutInSeconds, s.UserSessionMaxLifetimeInSeconds
}

func (s *Settings) Identity() identity.Policy {
	return identity.Resolve(s.SignInIdentifier, s.EmailCollection)
}

func (s *Settings) CanResetByEmail() bool {
	return s.SMTPEnabled && s.Identity().Collection != identity.None
}

// IdentifierCounts includes disabled accounts in the mailbox totals.
type IdentifierCounts struct {
	MissingEmail, MissingUsername, MissingBoth int64
	Emails, Pending, Registrations             int64
}

func (c IdentifierCounts) Missing(p identity.Policy) int64 {
	switch p.Mode {
	case identity.Mixed:
		return c.MissingBoth
	case identity.Email:
		return c.MissingEmail
	}
	if p.Collection == identity.Required {
		return c.MissingUsername + c.MissingEmail - c.MissingBoth
	}
	return c.MissingUsername
}

func (s *Settings) SignupCompatible(p identity.Policy) bool {
	return !s.SelfRegistrationEnabled || !s.SelfRegistrationRequiresEmailVerification || p.Collection == identity.Required
}

// AccountURL returns the auth server's own Account page URL at path (for example "/account" or
// "/account/profile") when the Account Hub is enabled, or "" when s is nil or the Hub is off
// (#1277). Every authserver link, redirect, welcome email, and OIDC profile claim asks this
// helper so none can point to a disabled Hub or a retired console account page.
func (s *Settings) AccountURL(baseURL, path string) string {
	if s == nil || !s.AccountHubEnabled {
		return ""
	}
	return strings.TrimRight(baseURL, "/") + path
}
