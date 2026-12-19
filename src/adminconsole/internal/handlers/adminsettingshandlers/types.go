package adminsettingshandlers

import (
	"strings"
	"time"

	"github.com/leodip/goiabada/adminconsole/internal/duration"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/i18n"
)

// generalErrorFields maps the general settings' refusals to the field each is about.
var generalErrorFields = map[string]string{
	i18n.ErrCodeSettingsGeneralAppNameRequired:                "appName",
	i18n.ErrCodeSettingsGeneralAppNameTooLong:                 "appName",
	i18n.ErrCodeSettingsAppNameAngleBrackets:                  "appName",
	i18n.ErrCodeSettingsGeneralIssuerURIInvalid:               "issuer",
	i18n.ErrCodeSettingsGeneralIssuerTooLong:                  "issuer",
	i18n.ErrCodeSettingsIssuerAngleBrackets:                   "issuer",
	i18n.ErrCodeSettingsGeneralAccountDeletionEnabledRequired: "accountDeletionEnabled",
	i18n.ErrCodeSettingsGeneralAccountHubEnabledRequired:      "accountHubEnabled",
}

// newUserDefaultsErrorFields maps the new-user defaults' refusals to the picker group each is
// about (#1122 decision 8). Conflicts and access refusals name neither group and stay in the top
// notice of the New users form.
var newUserDefaultsErrorFields = map[string]string{
	i18n.ErrCodeNewUserDefaultsRoleNotFound:        "newUserDefaultRoles",
	i18n.ErrCodeNewUserDefaultsRoleAdministrative:  "newUserDefaultRoles",
	i18n.ErrCodeNewUserDefaultsGroupNotFound:       "newUserDefaultGroups",
	i18n.ErrCodeNewUserDefaultsGroupAdministrative: "newUserDefaultGroups",
	i18n.ErrCodeNewUserDefaultsGroupsTooMany:       "newUserDefaultGroups",
}

// sessionsErrorFields maps the session settings' refusals to the field each is about.
var sessionsErrorFields = map[string]string{
	i18n.ErrCodeSettingsSessionsIdleTimeoutNotPositive:                  "userSessionIdleTimeoutAmount",
	i18n.ErrCodeSettingsSessionsIdleTimeoutTooLarge:                     "userSessionIdleTimeoutAmount",
	i18n.ErrCodeSettingsSessionsIdleTimeoutAboveMaxLifetime:             "userSessionIdleTimeoutAmount",
	i18n.ErrCodeSettingsSessionsMaxLifetimeNotPositive:                  "userSessionMaxLifetimeAmount",
	i18n.ErrCodeSettingsSessionsMaxLifetimeTooLarge:                     "userSessionMaxLifetimeAmount",
	i18n.ErrCodeSettingsSessionsMaxSessionsPerUserRequired:              "maxUserSessionsPerUser",
	i18n.ErrCodeSettingsSessionsMaxSessionsPerUserOutOfRange:            "maxUserSessionsPerUser",
	i18n.ErrCodeSettingsSessionsKeepSignedInRequired:                    "keepSignedIn",
	i18n.ErrCodeSettingsSessionsKeepSignedInInvalid:                     "keepSignedIn",
	i18n.ErrCodeSettingsSessionsKeepSignedInIdleTimeoutRequired:         "keepSignedInIdleTimeoutAmount",
	i18n.ErrCodeSettingsSessionsKeepSignedInIdleTimeoutNotPositive:      "keepSignedInIdleTimeoutAmount",
	i18n.ErrCodeSettingsSessionsKeepSignedInIdleTimeoutTooLarge:         "keepSignedInIdleTimeoutAmount",
	i18n.ErrCodeSettingsSessionsKeepSignedInIdleTimeoutAboveMaxLifetime: "keepSignedInIdleTimeoutAmount",
	i18n.ErrCodeSettingsSessionsKeepSignedInIdleTimeoutBelowRegular:     "keepSignedInIdleTimeoutAmount",
	i18n.ErrCodeSettingsSessionsKeepSignedInMaxLifetimeRequired:         "keepSignedInMaxLifetimeAmount",
	i18n.ErrCodeSettingsSessionsKeepSignedInMaxLifetimeNotPositive:      "keepSignedInMaxLifetimeAmount",
	i18n.ErrCodeSettingsSessionsKeepSignedInMaxLifetimeTooLarge:         "keepSignedInMaxLifetimeAmount",
	i18n.ErrCodeSettingsSessionsKeepSignedInMaxLifetimeBelowRegular:     "keepSignedInMaxLifetimeAmount",
}

// auditLogsErrorFields maps the audit logging settings' refusals to the retention, the one field
// they can be about.
var auditLogsErrorFields = map[string]string{
	i18n.ErrCodeSettingsAuditLogsRetentionDaysNegative: "auditLogRetentionDays",
	i18n.ErrCodeSettingsAuditLogsRetentionDaysTooLarge: "auditLogRetentionDays",
}

// emailErrorFields maps the email settings' refusals to the field each is about. A host changed
// with a password saved for the old one is the password's to answer, and a connection that fails
// the host's, which names where it went.
var emailErrorFields = map[string]string{
	i18n.ErrCodeSettingsEmailSMTPHostRequired:             "hostOrIP",
	i18n.ErrCodeSettingsEmailSMTPHostTooLong:              "hostOrIP",
	i18n.ErrCodeSettingsEmailConnectFailedHostNotFound:    "hostOrIP",
	i18n.ErrCodeSettingsEmailConnectFailedTimedOut:        "hostOrIP",
	i18n.ErrCodeSettingsEmailConnectFailedRefused:         "hostOrIP",
	i18n.ErrCodeSettingsEmailConnectFailed:                "hostOrIP",
	i18n.ErrCodeSettingsEmailSMTPPortRequired:             "port",
	i18n.ErrCodeSettingsEmailSMTPPortOutOfRange:           "port",
	i18n.ErrCodeSettingsEmailSMTPEncryptionInvalid:        "smtpEncryption",
	i18n.ErrCodeSettingsEmailSMTPUsernameTooLong:          "username",
	i18n.ErrCodeSettingsEmailSMTPUsernameInvalidCharacter: "username",
	i18n.ErrCodeSettingsEmailSMTPPasswordTooLong:          "password",
	i18n.ErrCodeSettingsEmailSMTPPasswordInvalidCharacter: "password",
	i18n.ErrCodeSettingsEmailSMTPPasswordAndClear:         "password",
	i18n.ErrCodeSettingsEmailSMTPHostChanged:              "password",
	i18n.ErrCodeSettingsEmailSMTPFromNameTooLong:          "fromName",
	i18n.ErrCodeSettingsSMTPFromNameAngleBrackets:         "fromName",
	i18n.ErrCodeSettingsEmailSMTPFromEmailRequired:        "fromEmail",
	i18n.ErrCodeSettingsEmailSMTPFromEmailTooLong:         "fromEmail",
	i18n.ErrCodeEmailRequired:                             "fromEmail",
	i18n.ErrCodeEmailInvalidFormat:                        "fromEmail",
	i18n.ErrCodeEmailTooLong:                              "fromEmail",
}

// turnstileErrorFields maps the Turnstile settings' refusals to the field each is about. A site key
// changed with a secret key saved for the old one is the secret key's to answer, as a changed SMTP
// host is the password's, and a removal refused while the challenge stays on is the removal
// checkbox's, since it disables the secret key's box.
var turnstileErrorFields = map[string]string{
	i18n.ErrCodeSettingsTurnstileSiteKeyRequired:            "turnstileSiteKey",
	i18n.ErrCodeSettingsTurnstileSiteKeyTooLong:             "turnstileSiteKey",
	i18n.ErrCodeSettingsTurnstileSecretKeyRequired:          "turnstileSecretKey",
	i18n.ErrCodeSettingsTurnstileSecretKeyTooLong:           "turnstileSecretKey",
	i18n.ErrCodeSettingsTurnstileSecretKeyAndClear:          "turnstileSecretKey",
	i18n.ErrCodeSettingsTurnstileSiteKeyChanged:             "turnstileSecretKey",
	i18n.ErrCodeSettingsTurnstileSecretKeyRejected:          "turnstileSecretKey",
	i18n.ErrCodeSettingsTurnstileSecretKeyUnchecked:         "turnstileSecretKey",
	i18n.ErrCodeSettingsTurnstileSecretKeyClearWhileEnabled: "clearTurnstileSecretKey",
}

// sendTestErrorFields maps the test email's refusals about its address to that field. A send that
// fails is the server's, and names no field.
var sendTestErrorFields = map[string]string{
	i18n.ErrCodeSettingsEmailDestinationRequired: "destinationEmail",
	i18n.ErrCodeEmailRequired:                    "destinationEmail",
	i18n.ErrCodeEmailInvalidFormat:               "destinationEmail",
	i18n.ErrCodeEmailTooLong:                     "destinationEmail",
}

// tokensErrorFields maps the token settings' refusals to the duration amount input each is about.
// The idle timeout above the maximum lifetime shares the client tokens' key.
var tokensErrorFields = map[string]string{
	i18n.ErrCodeSettingsTokensTokenExpirationNotPositive:       "tokenExpirationAmount",
	i18n.ErrCodeSettingsTokensTokenExpirationTooLarge:          "tokenExpirationAmount",
	i18n.ErrCodeSettingsTokensOfflineIdleTimeoutNotPositive:    "refreshTokenOfflineIdleTimeoutAmount",
	i18n.ErrCodeSettingsTokensOfflineIdleTimeoutTooLarge:       "refreshTokenOfflineIdleTimeoutAmount",
	i18n.ErrCodeClientTokensOfflineIdleTimeoutAboveMaxLifetime: "refreshTokenOfflineIdleTimeoutAmount",
	i18n.ErrCodeSettingsTokensOfflineMaxLifetimeNotPositive:    "refreshTokenOfflineMaxLifetimeAmount",
	i18n.ErrCodeSettingsTokensOfflineMaxLifetimeTooLarge:       "refreshTokenOfflineMaxLifetimeAmount",
}

// SettingsEmailGet is the email settings page as loaded. SMTPPassword is always empty: the API never
// returns the stored password, only HasSMTPPassword, which draws the Saved or Not set badge and
// offers the removal. SavedSMTPHost is the host that password was saved for, which the page's
// host-change warning compares the host box against (#410).
type SettingsEmailGet struct {
	SMTPEnabled       bool
	SMTPHost          string
	SMTPPort          int
	SMTPUsername      string
	SMTPPassword      string
	SMTPEncryption    string
	SMTPFromName      string
	SMTPFromEmail     string
	HasSMTPPassword   bool
	SavedSMTPHost     string
	ClearSMTPPassword bool
}

// SettingsTurnstile is the Turnstile settings page, as loaded or as a refused save submitted it.
// TurnstileSecretKey is empty on load: the API never returns the stored secret key, only
// HasTurnstileSecretKey, which draws the Saved or Not set badge and offers the removal. On a redraw
// it is the key as typed, so a resubmission sends it rather than keeping the old one.
// SavedTurnstileEnabled is the switch as stored, which decides whether ticking it asks first: the
// page's hidden fields carry it and HasTurnstileSecretKey through a refused save (#642 decision 11).
type SettingsTurnstile struct {
	TurnstileEnabled        bool
	TurnstileSiteKey        string
	TurnstileSecretKey      string
	HasTurnstileSecretKey   bool
	ClearTurnstileSecretKey bool
	SavedTurnstileEnabled   bool
}

// SettingsEmailPost is the email settings form as submitted, which a refused save is redrawn from:
// the typed password goes back in its box, and HasSMTPPassword and SavedSMTPHost come back from the
// hidden fields the page was loaded with, so the badge, the removal checkbox and the host-change
// warning stay as they were (#410).
type SettingsEmailPost struct {
	SMTPEnabled       bool
	SMTPHost          string
	SMTPPort          string
	SMTPUsername      string
	SMTPPassword      string
	SMTPEncryption    string
	SMTPFromName      string
	SMTPFromEmail     string
	HasSMTPPassword   bool
	SavedSMTPHost     string
	ClearSMTPPassword bool
}

type SettingsGeneral struct {
	AppName                                   string
	Issuer                                    string
	SelfRegistrationEnabled                   bool
	SelfRegistrationRequiresEmailVerification bool
	DynamicClientRegistrationEnabled          bool
	PasswordPolicy                            string
	PKCERequired                              bool
	ImplicitFlowEnabled                       bool
	// ResourceOwnerPasswordCredentialsEnabled enables ROPC grant type (RFC 6749 §4.3)
	// SECURITY NOTE: ROPC is deprecated in OAuth 2.1 due to credential exposure risks
	ResourceOwnerPasswordCredentialsEnabled bool
	// AccountDeletionEnabled is "Let users delete their own account", under Account deletion (#783).
	AccountDeletionEnabled bool
	// AccountHubEnabled is "Enable the Account Hub", under Account Hub (#1276).
	AccountHubEnabled bool
}

// NewUserDefaultChoice is one eligible role or group offered in the New users pickers on
// Settings > General (#1122 decision 12).
type NewUserDefaultChoice struct {
	ID          int64
	Identifier  string
	Description string
	Selected    bool
}

// SettingsKey is one signing key as the keys page lists it. The page also writes the list into its
// signing-keys data block, where html/template encodes it as JSON for the page's script, so each
// field declares the key it is written under, and a field is respelled without moving its key (#482
// decision 7).
type SettingsKey struct {
	ID int64 `json:"Id"`
	// CreatedAt is the instant rather than pre-rendered text: the page formats it with the
	// DateTime template function, which reads the layout from the viewer's catalog. Formatting
	// it here produced "02 Jan 2006 15:04:05 MST" under every locale, month name included,
	// because Go's time.Format has no locale of its own (#373).
	CreatedAt        *time.Time `json:"CreatedAt"`
	State            string     `json:"State"`
	KeyIdentifier    string     `json:"KeyIdentifier"`
	Type             string     `json:"Type"`
	Algorithm        string     `json:"Algorithm"`
	PublicKeyASN1DER string     `json:"PublicKeyASN1DER"`
	PublicKeyPEM     string     `json:"PublicKeyPEM"`
	PublicKeyJWK     string     `json:"PublicKeyJWK"`
}

// rememberBrowserErrorFields maps the remembered-browser policy's refusals to the field each is
// about.
var rememberBrowserErrorFields = map[string]string{
	i18n.ErrCodeSettingsRememberBrowserEnabledRequired:        "rememberBrowserEnabled",
	i18n.ErrCodeSettingsRememberBrowserLifetimeDaysRequired:   "lifetimeDays",
	i18n.ErrCodeSettingsRememberBrowserLifetimeDaysOutOfRange: "lifetimeDays",
}

// SettingsRememberBrowser holds the remembered-browser settings form as loaded or redrawn after a
// refusal. Enabled carries "true" or "false" (or "" when missing/malformed) and LifetimeDays
// preserves the typed string on refusal.
type SettingsRememberBrowser struct {
	AdminVerification string
	Enabled           string
	LifetimeDays      string
	EnabledBool       bool
	LifetimeDaysInt   int
}

// SignInMethodLabelItem is a localized factor kind or prerequisite label with a flag saying whether
// the value fell back to a raw identifier that should be isolated left to right (#1110 decision 8).
type SignInMethodLabelItem struct {
	ID    string
	Label string
	IsRaw bool
}

// SignInMethodFallbackItem describes a registered fallback method linked to a primary method
// without a separate checkbox (#1110 decision 8).
type SignInMethodFallbackItem struct {
	ID       string
	Name     string
	NameIsID bool
}

// SignInMethodRow is one eligible primary method rendered inside a level group in the editor or
// reader view (#1110 decisions 8, 9 and 13).
type SignInMethodRow struct {
	ID            string
	DOMID         string
	Name          string
	NameIsID      bool
	Checked       bool
	Disabled      bool
	Available     bool
	Focus         bool
	ShowOrder     bool
	OrderPosition int
	ShowMove      bool
	CanMoveUp     bool
	CanMoveDown   bool
	Kinds         []SignInMethodLabelItem
	Needs         []SignInMethodLabelItem
	MissingNeeds  []SignInMethodLabelItem
	Fallbacks     []SignInMethodFallbackItem
}

// SignInMethodAdviceItem is one localized hint or warning rendered beside a level (#1110
// decisions 5, 8 and 9).
type SignInMethodAdviceItem struct {
	Code    string
	Level   int
	Message string
}

// SignInMethodDiagnosticItem is one localized stored-policy diagnostic rendered beside a level
// (#1110 decisions 2 and 6).
type SignInMethodDiagnosticItem struct {
	Code    string
	Level   int
	Message string
}

// SignInMethodsLevelView holds all methods, advice and diagnostics for level 1 or level 2.
type SignInMethodsLevelView struct {
	AccountFallbacks    []SignInMethodFallbackItem
	Level               int
	Methods             []SignInMethodRow
	SelectedMethods     []SignInMethodRow
	UnselectedMethods   []SignInMethodRow
	SubmittedOnly       bool
	HasFocusableControl bool
	Hints               []SignInMethodAdviceItem
	Warnings            []SignInMethodAdviceItem
	Diagnostics         []SignInMethodDiagnosticItem
}

// SettingsSignInMethodsView holds both levels' view models for the editor and reader views.
type SettingsSignInMethodsView struct {
	Level1              SignInMethodsLevelView
	Level2              SignInMethodsLevelView
	ShowUpdateSelection bool
}

// SignInMethodsConfirmView holds saved and proposed choices and advice for the conditional
// confirmation page (#1110 decision 9).
type SignInMethodsConfirmView struct {
	DraftID                 string
	ExpectedSavedLevel1JSON string
	ExpectedSavedLevel2JSON string
	ProposedLevel1JSON      string
	ProposedLevel2JSON      string
	SavedLevel1             SignInMethodsLevelView
	ProposedLevel1          SignInMethodsLevelView
	SavedLevel2             SignInMethodsLevelView
	ProposedLevel2          SignInMethodsLevelView
	NewWarnings             []SignInMethodAdviceItem
}

type SettingsSessionGet struct {
	UserSessionIdleTimeoutInSeconds  int
	UserSessionMaxLifetimeInSeconds  int
	UserSessionIdleTimeout           duration.FieldValue
	UserSessionMaxLifetime           duration.FieldValue
	MaxUserSessionsPerUser           int
	KeepSignedIn                     string
	KeepSignedInIdleTimeoutInSeconds int
	KeepSignedInMaxLifetimeInSeconds int
	KeepSignedInIdleTimeout          duration.FieldValue
	KeepSignedInMaxLifetime          duration.FieldValue
}

func (s SettingsSessionGet) UserSessionIdleTimeoutField() duration.FieldValue {
	if s.UserSessionIdleTimeout.Unit != "" {
		return s.UserSessionIdleTimeout
	}
	return duration.FromSeconds(s.UserSessionIdleTimeoutInSeconds)
}

func (s SettingsSessionGet) UserSessionMaxLifetimeField() duration.FieldValue {
	if s.UserSessionMaxLifetime.Unit != "" {
		return s.UserSessionMaxLifetime
	}
	return duration.FromSeconds(s.UserSessionMaxLifetimeInSeconds)
}

func (s SettingsSessionGet) KeepSignedInIdleTimeoutField() duration.FieldValue {
	if s.KeepSignedInIdleTimeout.Unit != "" {
		return s.KeepSignedInIdleTimeout
	}
	return duration.FromSeconds(s.KeepSignedInIdleTimeoutInSeconds)
}

func (s SettingsSessionGet) KeepSignedInMaxLifetimeField() duration.FieldValue {
	if s.KeepSignedInMaxLifetime.Unit != "" {
		return s.KeepSignedInMaxLifetime
	}
	return duration.FromSeconds(s.KeepSignedInMaxLifetimeInSeconds)
}

type SettingsSessionPost struct {
	UserSessionIdleTimeout  duration.FieldValue
	UserSessionMaxLifetime  duration.FieldValue
	MaxUserSessionsPerUser  string
	KeepSignedIn            string
	KeepSignedInIdleTimeout duration.FieldValue
	KeepSignedInMaxLifetime duration.FieldValue
}

func (s SettingsSessionPost) UserSessionIdleTimeoutField() duration.FieldValue {
	return s.UserSessionIdleTimeout
}

func (s SettingsSessionPost) UserSessionMaxLifetimeField() duration.FieldValue {
	return s.UserSessionMaxLifetime
}

func (s SettingsSessionPost) KeepSignedInIdleTimeoutField() duration.FieldValue {
	return s.KeepSignedInIdleTimeout
}

func (s SettingsSessionPost) KeepSignedInMaxLifetimeField() duration.FieldValue {
	return s.KeepSignedInMaxLifetime
}

type SettingsTokenGet struct {
	TokenExpirationInSeconds                int
	RefreshTokenOfflineIdleTimeoutInSeconds int
	RefreshTokenOfflineMaxLifetimeInSeconds int
	TokenExpiration                         duration.FieldValue
	RefreshTokenOfflineIdleTimeout          duration.FieldValue
	RefreshTokenOfflineMaxLifetime          duration.FieldValue
	IncludeOpenIDConnectClaimsInAccessToken bool
	IncludeOpenIDConnectClaimsInIDToken     bool
}

func (s SettingsTokenGet) TokenExpirationField() duration.FieldValue {
	if s.TokenExpiration.Unit != "" {
		return s.TokenExpiration
	}
	return duration.FromSeconds(s.TokenExpirationInSeconds)
}

func (s SettingsTokenGet) RefreshTokenOfflineIdleTimeoutField() duration.FieldValue {
	if s.RefreshTokenOfflineIdleTimeout.Unit != "" {
		return s.RefreshTokenOfflineIdleTimeout
	}
	return duration.FromSeconds(s.RefreshTokenOfflineIdleTimeoutInSeconds)
}

func (s SettingsTokenGet) RefreshTokenOfflineMaxLifetimeField() duration.FieldValue {
	if s.RefreshTokenOfflineMaxLifetime.Unit != "" {
		return s.RefreshTokenOfflineMaxLifetime
	}
	return duration.FromSeconds(s.RefreshTokenOfflineMaxLifetimeInSeconds)
}

type SettingsTokenPost struct {
	TokenExpiration                         duration.FieldValue
	RefreshTokenOfflineIdleTimeout          duration.FieldValue
	RefreshTokenOfflineMaxLifetime          duration.FieldValue
	IncludeOpenIDConnectClaimsInAccessToken bool
	IncludeOpenIDConnectClaimsInIDToken     bool
}

func (s SettingsTokenPost) TokenExpirationField() duration.FieldValue {
	return s.TokenExpiration
}

func (s SettingsTokenPost) RefreshTokenOfflineIdleTimeoutField() duration.FieldValue {
	return s.RefreshTokenOfflineIdleTimeout
}

func (s SettingsTokenPost) RefreshTokenOfflineMaxLifetimeField() duration.FieldValue {
	return s.RefreshTokenOfflineMaxLifetime
}

type SettingsAuditLogsGet struct {
	AuditLogsInConsoleEnabled  bool
	AuditLogsInDatabaseEnabled bool
	AuditLogRetentionDays      int
}

type SettingsAuditLogsPost struct {
	AuditLogsInConsoleEnabled  bool
	AuditLogsInDatabaseEnabled bool
	AuditLogRetentionDays      string
}

// AuditLogRow is one audit log entry as the viewer draws it: its details read as keys and values
// when they parse as a JSON object, DetailsParsed, and shown as written otherwise.
type AuditLogRow struct {
	api.AuditLogResponse
	DetailPairs   []AuditLogDetail
	DetailsParsed bool
}

// EventSegments is the event's name cut after each underscore, so a phone breaks it between its
// words rather than inside one.
func (r AuditLogRow) EventSegments() []string {
	return strings.SplitAfter(r.AuditEvent, "_")
}

// AuditLogDetail is one key of an audit log entry's details and its value as text.
type AuditLogDetail struct {
	Key   string
	Value string
}

type AuditLogsPageResult struct {
	AuditLogs  []api.AuditLogResponse
	Rows       []AuditLogRow
	Total      int
	Page       int
	PageSize   int
	AuditEvent string
	RequestID  string
	UserID     string
}
