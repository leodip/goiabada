package api

import (
	"time"
)

// PublicSettingsResponse is what /api/public/settings answers. That endpoint needs no
// authentication, so this type is the entire boundary between an anonymous caller and every field
// of record.Settings, among them the legacy AES encryption key and the encrypted SMTP
// password. The auth server's handler_public_settings_test.go holds that boundary in two
// directions: an allowlist of the fields below, and a case filling the model with recognizable
// secrets and asserting none of them reach the body.
//
// Issuer is here because the admin console needs the value the auth server stamps into the iss
// claim, and OIDC Core 1.0 section 3.1.3.7 requires a relying party to match it exactly. It
// discloses nothing new: OIDC Discovery 1.0 section 3 already requires the same value to be served
// to anonymous callers at /.well-known/openid-configuration (#285).
//
// PasswordRules is here because the admin console states the stored password policy's rules under
// its password fields, as the auth server's registration, activation and reset forms do (#550
// decision 11). It discloses nothing new: the registration form states the same rules to anyone
// while registration is on, and NIST SP 800-63B assumes an attacker knows them.
//
// It was declared twice until #350, once per module, field for field, with nothing in the build
// checking that the two agreed: a field added on one side and forgotten on the other decoded to its
// zero value in the console, silently. One declaration in the package both modules already share is
// what ends that.
// SignInIdentifier and EmailCollection are already visible on the public forms.
type PublicSettingsResponse struct {
	AppName          string `json:"appName"`
	SignInIdentifier string `json:"signInIdentifier"`
	EmailCollection  string `json:"emailCollection"`
	SMTPEnabled      bool   `json:"smtpEnabled"`
	Issuer           string `json:"issuer"`

	// Brand is the brand of the admin console's own client, or the default brand when that client
	// has none of its own, which the console draws every page in, as the auth server draws that
	// client's sign-in pages (#810 decision 3, #812 decision 7). It is absent when the auth server
	// cannot read the brand, and from an auth server older than brands; the console then draws its
	// pages automatic, in the built-in colors.
	Brand *PublicBrandResponse `json:"brand,omitempty"`

	// AccountDeletionEnabled is whether users may delete their own account. The admin console's
	// user menu reads it to decide whether to show the Delete account launcher, while self-service
	// deletion itself runs on the auth server. It is a policy, not data about anyone, so an
	// anonymous caller learning it is harmless (#783 decision 6).
	AccountDeletionEnabled bool `json:"accountDeletionEnabled"`

	// AccountHubEnabled is whether authserver's /account Account Hub is enabled (#1276).
	// It is a policy switch, not data about anyone.
	AccountHubEnabled bool `json:"accountHubEnabled"`

	PasswordRules PasswordRulesResponse `json:"passwordRules"`

	// AdminConsoleScopes is the sixteen full authserver scope strings that open the Admin API, in
	// core/abilities' order (#1131 decision 10, assumption 8). The admin console requests these
	// alongside openid, email, profile and authserver:manage-account (#1127); an older auth server
	// that omits this field leaves the console falling back to its built-in default scope list.
	// These are built-in scope names only, not data about any user or secret.
	AdminConsoleScopes []string `json:"adminConsoleScopes"`
}

// ConsoleVerificationResponse is read with the admin console's browser-session
// token. Keep deployment policy out of the anonymous PublicSettingsResponse.
type ConsoleVerificationResponse struct {
	AdminVerification string `json:"adminVerification"`
}

// PublicBrandResponse is what a page drawn in a brand takes from it: its appearance, auto,
// light or dark, and the absolute URLs of its two stylesheets, either of which a page links after
// main.css (#813 decision 9). StylesheetURL is the full one, the colors and the kit (corners, font
// and background), which the end-user pages link; ColorsStylesheetURL sets the colors alone, which
// the admin pages link. The URLs are opaque to the admin console, which links them as given and
// never builds one (#810 decision 3). Both stylesheets are served to anyone, so no value discloses
// anything a page does not.
//
// LogoURL, DarkLogoURL and FaviconURL are the absolute URLs of the brand's logo, dark logo and
// favicon, each left out when its slot is empty; DarkLogoURL is left out too while there is no logo.
// HideAppName is whether the app name's text gives way to the logo, which it does only beside one,
// so it is false while there is no logo (#813 decision 5). A brand's sign-in pages show all of these
// to anyone (#813 decision 9).
//
// HasBackground is whether the brand has a background image, whatever its fit, which the console's
// card pages then draw the footer on a panel over (#814 decision 6 and D1); the full stylesheet
// draws the image itself, and the brand's sign-in pages show it to anyone.
//
// FooterLinks are the brand's footer links in order, each with its fallback label and every label
// it has per language, so the console picks one by each page's language (brandkit.FooterLinkLabel),
// and SupportEmail, SupportURL and SupportPhone are its support contact. They are always carried,
// [] for no links and "" for an unset value, as a brand's answer carries them, and the brand's
// sign-in pages draw all of them under the card for anyone (#814 decision 9).
type PublicBrandResponse struct {
	Appearance              string `json:"appearance"`
	StylesheetURL           string `json:"stylesheetUrl"`
	ColorsStylesheetURL     string `json:"colorsStylesheetUrl"`
	SafeStylesheetURL       string `json:"safeStylesheetUrl"`
	SafeColorsStylesheetURL string `json:"safeColorsStylesheetUrl"`
	SafeMode                bool   `json:"safeMode"`
	LogoURL                 string `json:"logoUrl,omitempty"`
	DarkLogoURL             string `json:"darkLogoUrl,omitempty"`
	FaviconURL              string `json:"faviconUrl,omitempty"`
	HideAppName             bool   `json:"hideAppName"`
	HasBackground           bool   `json:"hasBackground"`

	FooterLinks  []BrandFooterLinkResponse `json:"footerLinks"`
	SupportEmail string                    `json:"supportEmail"`
	SupportURL   string                    `json:"supportUrl"`
	SupportPhone string                    `json:"supportPhone"`
}

// PasswordRulesResponse is what the stored password policy asks of a new password, as data: the
// minimum length in characters, the kinds of character it requires, and whether it refuses a
// commonly used password and one too close to the account's email address, username or the app's
// name. core/passwordrules builds the sentence a page shows from it, so the two applications word
// the same rules alike. The maximum is left out, as the sentence leaves it to its refusal.
type PasswordRulesResponse struct {
	MinLength           int  `json:"minLength"`
	RequiresLowercase   bool `json:"requiresLowercase"`
	RequiresUppercase   bool `json:"requiresUppercase"`
	RequiresNumber      bool `json:"requiresNumber"`
	RequiresSymbol      bool `json:"requiresSymbol"`
	RefusesCommon       bool `json:"refusesCommon"`
	RefusesAccountWords bool `json:"refusesAccountWords"`
}

// SettingsGeneralResponse represents the general settings returned by the API
type SettingsGeneralResponse struct {
	AppName                                   string `json:"appName"`
	Issuer                                    string `json:"issuer"`
	SelfRegistrationEnabled                   bool   `json:"selfRegistrationEnabled"`
	SelfRegistrationRequiresEmailVerification bool   `json:"selfRegistrationRequiresEmailVerification"`
	DynamicClientRegistrationEnabled          bool   `json:"dynamicClientRegistrationEnabled"`
	PasswordPolicy                            string `json:"passwordPolicy"`
	PKCERequired                              bool   `json:"pkceRequired"`
	// ImplicitFlowEnabled indicates whether implicit flow is enabled server-wide
	// SECURITY NOTE: Implicit flow is deprecated in OAuth 2.1
	ImplicitFlowEnabled bool `json:"implicitFlowEnabled"`
	// ResourceOwnerPasswordCredentialsEnabled indicates whether ROPC is enabled server-wide
	// RFC 6749 Section 4.3
	// SECURITY NOTE: ROPC is deprecated in OAuth 2.1 due to credential exposure risks
	ResourceOwnerPasswordCredentialsEnabled bool `json:"resourceOwnerPasswordCredentialsEnabled"`
	// AccountDeletionEnabled is whether users may delete their own account (#783).
	AccountDeletionEnabled bool `json:"accountDeletionEnabled"`
	// AccountHubEnabled is whether authserver's /account Account Hub is enabled (#1276).
	AccountHubEnabled bool `json:"accountHubEnabled"`
}

// UpdateSettingsGeneralRequest contains the general settings fields
// that can be updated via the admin API.
type UpdateSettingsGeneralRequest struct {
	AppName                                   string `json:"appName" put:"required"`
	Issuer                                    string `json:"issuer" put:"required"`
	SelfRegistrationEnabled                   bool   `json:"selfRegistrationEnabled" put:"required"`
	SelfRegistrationRequiresEmailVerification bool   `json:"selfRegistrationRequiresEmailVerification" put:"required"`
	DynamicClientRegistrationEnabled          bool   `json:"dynamicClientRegistrationEnabled" put:"required"`
	PasswordPolicy                            string `json:"passwordPolicy" put:"required"`
	PKCERequired                              bool   `json:"pkceRequired" put:"required"`
	// ImplicitFlowEnabled: when true, allows implicit flow (response_type=token, id_token, id_token token)
	// SECURITY NOTE: Implicit flow is deprecated in OAuth 2.1
	ImplicitFlowEnabled bool `json:"implicitFlowEnabled" put:"required"`
	// ResourceOwnerPasswordCredentialsEnabled: when true, allows grant_type=password at token endpoint
	// RFC 6749 Section 4.3
	// SECURITY NOTE: ROPC is deprecated in OAuth 2.1 due to credential exposure risks
	ResourceOwnerPasswordCredentialsEnabled bool `json:"resourceOwnerPasswordCredentialsEnabled" put:"required"`
	// AccountDeletionEnabled is required on the wire. It is a pointer so an absent or null field
	// is told from false and refused, rather than turning deletion off for a caller that does not
	// know the field (#783 decision 5).
	AccountDeletionEnabled *bool `json:"accountDeletionEnabled" put:"required"`
	// AccountHubEnabled is required on the wire for the same reason as AccountDeletionEnabled:
	// an absent or null field must not silently disable the Account Hub (#1276).
	AccountHubEnabled *bool `json:"accountHubEnabled" put:"required"`
}

// NewUserDefaultRoleResponse names one role selected for every newly created user, returned on
// GET and PUT /api/v1/admin/settings/new-user-defaults without broader role details (#1122
// decision 8).
type NewUserDefaultRoleResponse struct {
	ID             int64  `json:"id"`
	RoleIdentifier string `json:"roleIdentifier"`
}

// NewUserDefaultGroupResponse names one group selected for every newly created user, returned on
// GET and PUT /api/v1/admin/settings/new-user-defaults without broader group details (#1122
// decision 8).
type NewUserDefaultGroupResponse struct {
	ID              int64  `json:"id"`
	GroupIdentifier string `json:"groupIdentifier"`
}

// SettingsNewUserDefaultsResponse represents the roles and groups given to every newly created
// user, returned by GET and PUT /api/v1/admin/settings/new-user-defaults (#1122 decision 8).
type SettingsNewUserDefaultsResponse struct {
	Roles  []NewUserDefaultRoleResponse  `json:"roles"`
	Groups []NewUserDefaultGroupResponse `json:"groups"`
}

// UpdateSettingsNewUserDefaultsRequest replaces both new-user default sets atomically (#1122
// decision 8). All four lists are required on the wire ([] for an empty set; absent or null is
// refused 400) (#1318).
type UpdateSettingsNewUserDefaultsRequest struct {
	RoleIDs          []int64 `json:"roleIds" put:"required"`
	GroupIDs         []int64 `json:"groupIds" put:"required"`
	ExpectedRoleIDs  []int64 `json:"expectedRoleIds" put:"required"`
	ExpectedGroupIDs []int64 `json:"expectedGroupIds" put:"required"`
}

// SettingsEmailResponse represents the email/SMTP settings returned by the API
type SettingsEmailResponse struct {
	SMTPEnabled     bool   `json:"smtpEnabled"`
	SMTPHost        string `json:"smtpHost"`
	SMTPPort        int    `json:"smtpPort"`
	SMTPUsername    string `json:"smtpUsername"`
	SMTPEncryption  string `json:"smtpEncryption"`
	SMTPFromName    string `json:"smtpFromName"`
	SMTPFromEmail   string `json:"smtpFromEmail"`
	HasSMTPPassword bool   `json:"hasSmtpPassword"`
}

// UpdateSettingsEmailRequest contains SMTP/email settings fields for update. An absent or empty
// SMTPPassword keeps the stored password, a non-empty one replaces it, and ClearSMTPPassword removes
// it; the two together are refused, and so is a host change while a password is stored that carries
// neither (#410).
type UpdateSettingsEmailRequest struct {
	SMTPEnabled       bool   `json:"smtpEnabled" put:"required"`
	SMTPHost          string `json:"smtpHost" put:"conditional"`
	SMTPPort          int    `json:"smtpPort" put:"conditional"`
	SMTPUsername      string `json:"smtpUsername" put:"conditional"`
	SMTPPassword      string `json:"smtpPassword" put:"optional"`
	ClearSMTPPassword bool   `json:"clearSmtpPassword" put:"optional"`
	SMTPEncryption    string `json:"smtpEncryption" put:"conditional"`
	SMTPFromName      string `json:"smtpFromName" put:"conditional"`
	SMTPFromEmail     string `json:"smtpFromEmail" put:"conditional"`
}

// SettingsTurnstileResponse is the Cloudflare Turnstile challenge's settings as the admin API
// answers them. The secret key is never answered: HasTurnstileSecretKey says whether one is stored
// (#642 decision 11).
type SettingsTurnstileResponse struct {
	TurnstileEnabled      bool   `json:"turnstileEnabled"`
	TurnstileSiteKey      string `json:"turnstileSiteKey"`
	HasTurnstileSecretKey bool   `json:"hasTurnstileSecretKey"`
}

// UpdateSettingsTurnstileRequest is a save of the Cloudflare Turnstile challenge's settings. An
// absent or empty TurnstileSecretKey keeps the stored secret, a non-empty one replaces it, and
// ClearTurnstileSecretKey removes it; the two together are refused, and so is a site key change
// while a secret is stored that carries neither (#642 decision 11).
type UpdateSettingsTurnstileRequest struct {
	TurnstileEnabled        bool   `json:"turnstileEnabled" put:"required"`
	TurnstileSiteKey        string `json:"turnstileSiteKey" put:"required"`
	TurnstileSecretKey      string `json:"turnstileSecretKey" put:"optional"`
	ClearTurnstileSecretKey bool   `json:"clearTurnstileSecretKey" put:"optional"`
}

// SendTestEmailRequest is used by the admin API to trigger a test email
type SendTestEmailRequest struct {
	To string `json:"to"`
}

// SendTestEmailResponse is a test send that succeeded. Encrypted is whether its message went over
// TLS: always for SSL/TLS and STARTTLS, and for STARTTLS if available whether the upgrade held.
type SendTestEmailResponse struct {
	Success   bool `json:"success"`
	Encrypted bool `json:"encrypted"`
}

// SettingsSessionsResponse represents the session settings returned by the API
type SettingsSessionsResponse struct {
	UserSessionIdleTimeoutInSeconds int `json:"userSessionIdleTimeoutInSeconds"`
	UserSessionMaxLifetimeInSeconds int `json:"userSessionMaxLifetimeInSeconds"`
	MaxUserSessionsPerUser          int `json:"maxUserSessionsPerUser"`
	// KeepSignedIn is "Keep users signed in after the browser closes": "always", "ask" or "never".
	KeepSignedIn                     string `json:"keepSignedIn"`
	KeepSignedInIdleTimeoutInSeconds int    `json:"keepSignedInIdleTimeoutInSeconds"`
	KeepSignedInMaxLifetimeInSeconds int    `json:"keepSignedInMaxLifetimeInSeconds"`
}

// UpdateSettingsSessionsRequest contains session-related settings fields for update
type UpdateSettingsSessionsRequest struct {
	UserSessionIdleTimeoutInSeconds int `json:"userSessionIdleTimeoutInSeconds" put:"required"`
	UserSessionMaxLifetimeInSeconds int `json:"userSessionMaxLifetimeInSeconds" put:"required"`
	// MaxUserSessionsPerUser is required on the wire. It is a pointer because 0 is a valid cap, no
	// limit, so an absent or null field must be told from 0 to be refused rather than turn the cap
	// off for a caller that does not know the field (#564 decision 6).
	MaxUserSessionsPerUser *int `json:"maxUserSessionsPerUser" put:"required"`
	// KeepSignedIn is required on the wire, one of "always", "ask" and "never": a caller that does
	// not know the field must not choose for the deployment by omission (#743 decision 4).
	KeepSignedIn string `json:"keepSignedIn" put:"required"`
	// KeepSignedInIdleTimeoutInSeconds and KeepSignedInMaxLifetimeInSeconds are required on the
	// wire: pointers so an absent or null field is refused as missing rather than read as 0 (#1107
	// decision 4).
	KeepSignedInIdleTimeoutInSeconds *int `json:"keepSignedInIdleTimeoutInSeconds" put:"required"`
	KeepSignedInMaxLifetimeInSeconds *int `json:"keepSignedInMaxLifetimeInSeconds" put:"required"`
}

// SettingsRememberBrowserResponse represents the remembered-browser policy settings returned by
// GET and PUT /api/v1/admin/settings/remember-browser.
type SettingsRememberBrowserResponse struct {
	AdminVerification string `json:"adminVerification,omitempty"`
	Enabled           bool   `json:"enabled"`
	LifetimeDays      int    `json:"lifetimeDays"`
}

// UpdateSettingsRememberBrowserRequest replaces the remembered-browser policy settings.
// Enabled and LifetimeDays are required. Pointers distinguish omitted fields from false or zero.
type UpdateSettingsRememberBrowserRequest struct {
	// Older callers omit this field and preserve the existing policy.
	AdminVerification *string `json:"adminVerification,omitempty" put:"optional"`
	Enabled           *bool   `json:"enabled" put:"required"`
	LifetimeDays      *int    `json:"lifetimeDays" put:"required"`
}

// SignInMethodResponse describes one registered sign-in method and its current deployment
// availability, returned inside SettingsSignInMethodsResponse in registry order (#1110 decision 6).
type SignInMethodResponse struct {
	ID                 string   `json:"id"`
	Kinds              []string `json:"kinds"`
	AllowedLevels      []int    `json:"allowedLevels"`
	RequiresEnrollment bool     `json:"requiresEnrollment"`
	Fallback           bool     `json:"fallback"`
	FallbackOf         *string  `json:"fallbackOf"`
	Needs              []string `json:"needs"`
	MissingNeeds       []string `json:"missingNeeds"`
	Available          bool     `json:"available"`
}

// SignInMethodAdviceResponse is one informational hint or warning for the deployment sign-in
// method policy (#1110 decisions 5, 6 and 9).
type SignInMethodAdviceResponse struct {
	Code  string   `json:"code"`
	Level int      `json:"level"`
	Kinds []string `json:"kinds"`
}

// SignInMethodDiagnosticResponse reports a stored-policy diagnostic for an authentication level
// (#1110 decisions 2 and 6).
type SignInMethodDiagnosticResponse struct {
	Code  string `json:"code"`
	Level int    `json:"level"`
}

// SettingsSignInMethodsResponse represents the complete deployment sign-in methods configuration
// returned by GET and successful PUT /api/v1/admin/settings/sign-in-methods (#1110 decisions 6
// and 9). All array fields are returned even when empty.
type SettingsSignInMethodsResponse struct {
	Level1      []string                         `json:"level1"`
	Level2      []string                         `json:"level2"`
	Methods     []SignInMethodResponse           `json:"methods"`
	Hints       []SignInMethodAdviceResponse     `json:"hints"`
	Warnings    []SignInMethodAdviceResponse     `json:"warnings"`
	Diagnostics []SignInMethodDiagnosticResponse `json:"diagnostics"`
}

// UpdateSettingsSignInMethodsRequest replaces both ordered deployment sign-in method lists on
// PUT /api/v1/admin/settings/sign-in-methods (#1110 decision 6).
type UpdateSettingsSignInMethodsRequest struct {
	Level1 []string `json:"level1" put:"required"`
	Level2 []string `json:"level2" put:"required"`
}

// SettingsTokensResponse represents the token settings returned by the API
type SettingsTokensResponse struct {
	TokenExpirationInSeconds                int  `json:"tokenExpirationInSeconds"`
	RefreshTokenOfflineIdleTimeoutInSeconds int  `json:"refreshTokenOfflineIdleTimeoutInSeconds"`
	RefreshTokenOfflineMaxLifetimeInSeconds int  `json:"refreshTokenOfflineMaxLifetimeInSeconds"`
	IncludeOpenIDConnectClaimsInAccessToken bool `json:"includeOpenIDConnectClaimsInAccessToken"`
	IncludeOpenIDConnectClaimsInIDToken     bool `json:"includeOpenIDConnectClaimsInIdToken"`
}

// UpdateSettingsTokensRequest contains token-related global settings fields for update
type UpdateSettingsTokensRequest struct {
	TokenExpirationInSeconds                int  `json:"tokenExpirationInSeconds" put:"required"`
	RefreshTokenOfflineIdleTimeoutInSeconds int  `json:"refreshTokenOfflineIdleTimeoutInSeconds" put:"required"`
	RefreshTokenOfflineMaxLifetimeInSeconds int  `json:"refreshTokenOfflineMaxLifetimeInSeconds" put:"required"`
	IncludeOpenIDConnectClaimsInAccessToken bool `json:"includeOpenIDConnectClaimsInAccessToken" put:"required"`
	IncludeOpenIDConnectClaimsInIDToken     bool `json:"includeOpenIDConnectClaimsInIdToken" put:"required"`
}

// SettingsAuditLogsResponse represents the audit log settings returned by the API
type SettingsAuditLogsResponse struct {
	AuditLogsInConsoleEnabled  bool `json:"auditLogsInConsoleEnabled"`
	AuditLogsInDatabaseEnabled bool `json:"auditLogsInDatabaseEnabled"`
	AuditLogRetentionDays      int  `json:"auditLogRetentionDays"`
}

// UpdateSettingsAuditLogsRequest contains audit log settings fields for update
type UpdateSettingsAuditLogsRequest struct {
	AuditLogsInConsoleEnabled  bool `json:"auditLogsInConsoleEnabled" put:"required"`
	AuditLogsInDatabaseEnabled bool `json:"auditLogsInDatabaseEnabled" put:"required"`
	AuditLogRetentionDays      int  `json:"auditLogRetentionDays" put:"required"`
}

// SettingsSigningKeyResponse represents a public view of a signing key
// exposed by the admin API. Private key material is never exposed.
type SettingsSigningKeyResponse struct {
	ID               int64      `json:"id"`
	CreatedAt        *time.Time `json:"createdAt"`
	State            string     `json:"state"`
	KeyIdentifier    string     `json:"keyIdentifier"`
	Type             string     `json:"type"`
	Algorithm        string     `json:"algorithm"`
	PublicKeyASN1DER string     `json:"publicKeyASN1DER"`
	PublicKeyPEM     string     `json:"publicKeyPEM"`
	PublicKeyJWK     string     `json:"publicKeyJWK"`
}

// GetSettingsKeysResponse wraps the list of signing keys
// for the admin settings keys endpoint.
type GetSettingsKeysResponse struct {
	Keys []SettingsSigningKeyResponse `json:"keys"`
}

// UpdateSettingsSignInIdentifierRequest is the PUT request body for sign-in identifier settings;
// SettingsSignInIdentifierResponse is the matching GET and PUT response body.
type UpdateSettingsSignInIdentifierRequest struct {
	SignInIdentifier string `json:"signInIdentifier" put:"required"`
	EmailCollection  string `json:"emailCollection" put:"required"`
}

type SettingsSignInIdentifierResponse struct {
	SignInIdentifier string `json:"signInIdentifier"`
	EmailCollection  string `json:"emailCollection"`
}
