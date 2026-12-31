package api

import (
	"time"
)

type UserResponse struct {
	ID            int64      `json:"id"`
	CreatedAt     *time.Time `json:"createdAt"`
	UpdatedAt     *time.Time `json:"updatedAt"`
	Enabled       bool       `json:"enabled"`
	Subject       string     `json:"subject"`
	Username      string     `json:"username"`
	GivenName     string     `json:"givenName"`
	MiddleName    string     `json:"middleName"`
	FamilyName    string     `json:"familyName"`
	Nickname      string     `json:"nickname"`
	Website       string     `json:"website"`
	Gender        string     `json:"gender"`
	Email         string     `json:"email"`
	EmailVerified bool       `json:"emailVerified"`
	// PendingEmail is the address waiting for a verification code to confirm a self-service email
	// change, or "" when no change is pending or the change has lapsed (#947 decisions 4 and 5).
	PendingEmail                  string     `json:"pendingEmail"`
	ZoneInfoCountryName           string     `json:"zoneInfoCountryName"`
	ZoneInfo                      string     `json:"zoneInfo"`
	Locale                        string     `json:"locale"`
	PageLanguage                  string     `json:"pageLanguage"`
	BirthDate                     *time.Time `json:"birthDate"`
	PhoneNumberCountryUniqueID    string     `json:"phoneNumberCountryUniqueId"`
	PhoneNumberCountryCallingCode string     `json:"phoneNumberCountryCallingCode"`
	PhoneNumber                   string     `json:"phoneNumber"`
	PhoneNumberVerified           bool       `json:"phoneNumberVerified"`
	AddressLine1                  string     `json:"addressLine1"`
	AddressLine2                  string     `json:"addressLine2"`
	AddressLocality               string     `json:"addressLocality"`
	AddressRegion                 string     `json:"addressRegion"`
	AddressPostalCode             string     `json:"addressPostalCode"`
	AddressCountry                string     `json:"addressCountry"`
	OTPEnabled                    bool       `json:"otpEnabled"`
	// OTPAuthenticatorDisabled is true while the user's authenticator is disabled after
	// 100 wrong codes in a row: OTPEnabled still reads true, every code is refused, and
	// turning OTP off is the way back, after which the user sets up a new one (#489).
	OTPAuthenticatorDisabled bool `json:"otpAuthenticatorDisabled"`
}

type SearchUsersResponse struct {
	Users []UserResponse `json:"users"`
	Total int            `json:"total"`
	Page  int            `json:"page"`
	Size  int            `json:"size"`
	Query string         `json:"query"`
}

// UserCallerCanResponse reports which guarded actions on a user the administrative policy lets the
// caller take, returned beside user on GET /api/v1/admin/users/{id} (#1131).
type UserCallerCanResponse struct {
	CredentialVerificationRequired bool `json:"credentialVerificationRequired,omitempty"`
	Change                         bool `json:"change"`
}

type GetUserResponse struct {
	User      UserResponse          `json:"user"`
	CallerCan UserCallerCanResponse `json:"callerCan"`
}

type CreateUserAdminRequest struct {
	Username      string `json:"username,omitempty"`
	Email         string `json:"email"`
	EmailVerified bool   `json:"emailVerified"`
	GivenName     string `json:"givenName"`
	MiddleName    string `json:"middleName"`
	FamilyName    string `json:"familyName"`
	// SetPasswordType selects how the new account gets a password.
	// SetPasswordTypeEmail sends a setup link; SetPasswordTypeNow requires Password on this
	// request. The property is published as a closed enum and is not required, which in OpenAPI
	// means absent is allowed and a present value must be one of the two: the endpoint refuses
	// any other with 400, and treats absent as SetPasswordTypeNow.
	SetPasswordType string `json:"setPasswordType,omitempty"`
	// Password is required unless a setup email will be sent, which means whenever
	// SetPasswordType is not SetPasswordTypeEmail, and on a deployment with no SMTP configured
	// whatever SetPasswordType says.
	Password string `json:"password,omitempty"`
}

// The two values CreateUserAdminRequest.SetPasswordType may take. Declared here, in the package
// both modules share, for the reason AccountLogoutResponseModeFormPost is: the auth server compares
// against them and the admin console sends them, and two literals in two modules is a disagreement
// nothing in the build can see.
//
// Unlike that one this is a genuinely closed set. Before #350 the handler compared against these
// two and refused nothing else, so a third value took neither branch and created an enabled account
// with no password, no setup code and no setup email — nobody was ever told it existed. The schema
// already promised the refusal; only the handler had to be taught to make it.
const (
	SetPasswordTypeNow   = "now"
	SetPasswordTypeEmail = "email"
)

type CreateUserResponse struct {
	User UserResponse `json:"user"`
	// SetupEmailSent is present exactly when the server set out to send a setup email, which is
	// when email is enabled and the request's setPasswordType is "email": true when it was sent,
	// false when the send failed. It is absent otherwise, so false never means "not asked" (#725).
	SetupEmailSent *bool `json:"setupEmailSent,omitempty"`
}

type UpdateUserEnabledRequest struct {
	Enabled bool `json:"enabled" put:"required"`
}

type UpdateUserProfileRequest struct {
	Username            string `json:"username" put:"required"`
	GivenName           string `json:"givenName" put:"required"`
	MiddleName          string `json:"middleName" put:"required"`
	FamilyName          string `json:"familyName" put:"required"`
	Nickname            string `json:"nickname" put:"required"`
	Website             string `json:"website" put:"required"`
	Gender              string `json:"gender" put:"required"`
	DateOfBirth         string `json:"dateOfBirth" put:"required"`
	ZoneInfoCountryName string `json:"zoneInfoCountryName" put:"required"`
	ZoneInfo            string `json:"zoneInfo" put:"required"`
	Locale              string `json:"locale" put:"required"`
	// PageLanguage is optional, unlike every other field here: nil leaves the stored page language
	// as it is, so a client written before the field existed does not reset its users to
	// Automatic; "" sets Automatic; any other value must be the tag of one of the auth server's
	// loaded catalogs (#631 decision 8).
	PageLanguage *string `json:"pageLanguage,omitempty" put:"optional"`
}

type UpdateUserAddressRequest struct {
	AddressLine1      string `json:"addressLine1" put:"required"`
	AddressLine2      string `json:"addressLine2" put:"required"`
	AddressLocality   string `json:"addressLocality" put:"required"`
	AddressRegion     string `json:"addressRegion" put:"required"`
	AddressPostalCode string `json:"addressPostalCode" put:"required"`
	AddressCountry    string `json:"addressCountry" put:"required"`
}

type UpdateUserPhoneRequest struct {
	PhoneCountryUniqueID string `json:"phoneCountryUniqueId" put:"required"`
	PhoneNumber          string `json:"phoneNumber" put:"required"`
	PhoneNumberVerified  bool   `json:"phoneNumberVerified" put:"required"`
}

type UpdateUserEmailRequest struct {
	Remove        bool   `json:"remove,omitempty" put:"optional"`
	Email         string `json:"email" put:"conditional"`
	EmailVerified bool   `json:"emailVerified" put:"conditional"`
}

type UpdateUserPasswordRequest struct {
	NewPassword string `json:"newPassword" put:"required"`
}

type UpdateUserOTPRequest struct {
	Enabled bool `json:"enabled" put:"required"`
}

type UpdateUserResponse struct {
	User UserResponse `json:"user"`
}

// GenerateUserEmailVerificationCodeResponse is returned by the admin API when
// generating a new email verification code for a user.
type GenerateUserEmailVerificationCodeResponse struct {
	VerificationCode          string     `json:"verificationCode"`
	VerificationCodeExpiresAt *time.Time `json:"verificationCodeExpiresAt"`
	UserID                    int64      `json:"userId"`
	Email                     string     `json:"email"`
}

type PhoneCountryResponse struct {
	UniqueID    string `json:"uniqueId"`
	Alpha2      string `json:"alpha2"`
	Emoji       string `json:"emoji"`
	CallingCode string `json:"callingCode"`
	Name        string `json:"name"`
}

type GetPhoneCountriesResponse struct {
	PhoneCountries []PhoneCountryResponse `json:"phoneCountries"`
}

type UserAttributeResponse struct {
	ID                   int64      `json:"id"`
	CreatedAt            *time.Time `json:"createdAt"`
	UpdatedAt            *time.Time `json:"updatedAt"`
	Key                  string     `json:"key"`
	Value                string     `json:"value"`
	IncludeInIDToken     bool       `json:"includeInIdToken"`
	IncludeInAccessToken bool       `json:"includeInAccessToken"`
	UserID               int64      `json:"userId"`
}

type GetUserAttributesResponse struct {
	Attributes []UserAttributeResponse `json:"attributes"`
}

type GetUserAttributeResponse struct {
	Attribute UserAttributeResponse `json:"attribute"`
}

type CreateUserAttributeRequest struct {
	Key                  string `json:"key"`
	Value                string `json:"value"`
	IncludeInIDToken     bool   `json:"includeInIdToken"`
	IncludeInAccessToken bool   `json:"includeInAccessToken"`
	UserID               int64  `json:"userId"`
}

type CreateUserAttributeResponse struct {
	Attribute UserAttributeResponse `json:"attribute"`
}

type UpdateUserAttributeRequest struct {
	Key                  string `json:"key" put:"required"`
	Value                string `json:"value" put:"required"`
	IncludeInIDToken     bool   `json:"includeInIdToken" put:"required"`
	IncludeInAccessToken bool   `json:"includeInAccessToken" put:"required"`
}

type UpdateUserAttributeResponse struct {
	Attribute UserAttributeResponse `json:"attribute"`
}

// UpdateUserGroupsRequest replaces the whole set of groups a user belongs to.
// ExpectedGroupIDs is the set as the caller last read it, as ExpectedPermissionIDs is on
// UpdateUserPermissionsRequest (#428).
type UpdateUserGroupsRequest struct {
	GroupIDs         []int64 `json:"groupIds" put:"required"`
	ExpectedGroupIDs []int64 `json:"expectedGroupIds" put:"required"`
}

type GetUserGroupsResponse struct {
	User   UserResponse    `json:"user"`
	Groups []GroupResponse `json:"groups"`
}

// UpdateUserPermissionsRequest replaces the whole set of permissions granted to a user.
//
// ExpectedPermissionIDs is the set as the caller last read it, required and compared as
// ExpectedRedirectURIs is: absent or null is refused, [] means the caller read no grants, and a
// stored set that differs answers 409 CONCURRENT_UPDATE (#428).
type UpdateUserPermissionsRequest struct {
	PermissionIDs         []int64 `json:"permissionIds" put:"required"`
	ExpectedPermissionIDs []int64 `json:"expectedPermissionIds" put:"required"`
}

type GetUserPermissionsResponse struct {
	User        UserResponse         `json:"user"`
	Permissions []PermissionResponse `json:"permissions"`
}

type SearchUsersWithGroupAnnotationResponse struct {
	Users []UserWithGroupMembershipResponse `json:"users"`
	Total int                               `json:"total"`
	Page  int                               `json:"page"`
	Size  int                               `json:"size"`
	Query string                            `json:"query"`
}

type UserWithGroupMembershipResponse struct {
	UserResponse
	InGroup bool `json:"inGroup"`
}

// UserWithPermissionResponse embeds user info and indicates whether
// the user has a specific permission (used for annotated user search).
type UserWithPermissionResponse struct {
	UserResponse
	HasPermission bool `json:"hasPermission"`
}

// SearchUsersWithPermissionAnnotationResponse returns paginated users
// annotated with whether they have a specific permission assigned.
type SearchUsersWithPermissionAnnotationResponse struct {
	Users []UserWithPermissionResponse `json:"users"`
	Total int                          `json:"total"`
	Page  int                          `json:"page"`
	Size  int                          `json:"size"`
	Query string                       `json:"query"`
}

// UserConsentResponse is a consent and the client it was given to. ClientName and
// ClientNameUnverified are the name the user was shown for that client on the consent screen and
// whether it is the client's own claim about itself, so a page listing a user's consents names
// each client as the user saw it. ClientDescription is the stored description on the admin
// endpoint; the account endpoint, which answers the user, carries it only as the consent screen
// shows it: when an administrator chose to show it, and never beside an unverified name, which is
// then the description already.
type UserConsentResponse struct {
	ID                   int64      `json:"id"`
	CreatedAt            *time.Time `json:"createdAt"`
	UpdatedAt            *time.Time `json:"updatedAt"`
	ClientID             int64      `json:"clientId"`
	UserID               int64      `json:"userId"`
	Scope                string     `json:"scope"`
	GrantedAt            *time.Time `json:"grantedAt"`
	ClientIdentifier     string     `json:"clientIdentifier"`
	ClientName           string     `json:"clientName"`
	ClientNameUnverified bool       `json:"clientNameUnverified"`
	ClientDescription    string     `json:"clientDescription"`
}

type GetUserConsentsResponse struct {
	Consents []UserConsentResponse `json:"consents"`
}

// ConnectedClientResponse is one client a user is connected to: one the user holds a stored
// consent with, or a live refresh token with, or both (#135 decision 4). ClientIdentifier,
// ClientName, ClientNameUnverified and ClientDescription are named and filled as
// UserConsentResponse's are on the same API. Consent is the stored consent, nil when there is
// none. GrantScope is the scopes recorded on the user's live refresh tokens with the client,
// merged into one space-delimited value, empty when there are none: what those tokens record, not
// what a refresh would issue now. IsCurrent is whether the client is the one the caller's token
// was issued to and the listed user is the caller (decision 5).
type ConnectedClientResponse struct {
	ClientID             int64                           `json:"clientId"`
	ClientIdentifier     string                          `json:"clientIdentifier"`
	ClientName           string                          `json:"clientName"`
	ClientNameUnverified bool                            `json:"clientNameUnverified"`
	ClientDescription    string                          `json:"clientDescription"`
	Consent              *ConnectedClientConsentResponse `json:"consent"`
	GrantScope           string                          `json:"grantScope"`
	IsCurrent            bool                            `json:"isCurrent"`
}

// ConnectedClientConsentResponse is a connected client's stored consent: its id, its
// space-delimited scopes and when it was given, nil for a consent that recorded no time.
type ConnectedClientConsentResponse struct {
	ID        int64      `json:"id"`
	Scope     string     `json:"scope"`
	GrantedAt *time.Time `json:"grantedAt"`
}

// GetConnectedClientsResponse is a user's connected clients. Clients is an empty array when there
// are none, never null.
type GetConnectedClientsResponse struct {
	Clients []ConnectedClientResponse `json:"clients"`
}

// UserExportResponse is what the auth server holds about one user, in one document, as GET
// /api/v1/admin/users/{id}/export answers it: what an operator hands a person who asked for their
// data (#781). It leaves out every attribute, the user's own or a group's, that no app receives,
// with both include-in-token flags off (#782 decision 8). Each part is the entry the matching
// admin API read answers, with two intentional exceptions: roles carry only their identifier,
// description and permissions (#1116 decision 24), and active remembered browsers carry only their
// five display fields — browserName, browserOS, createdAt, lastUsedAt and expiresAt — omitting
// managementId and any internal numeric key (#1170 decisions 6 and 13). Every list is in ascending
// numeric row id order, oldest first (rememberedBrowsers is sorted by internal numeric row id
// inside the trusted projection before the key is discarded), so two exports of one person compare
// line by line (#781 decision 3, #1170 decision 13). FormatVersion goes up only for a change that
// breaks a reader; a field added to a reused entry or an additive top-level list leaves it at 1.
type UserExportResponse struct {
	FormatVersion int       `json:"formatVersion"`
	ExportedAt    time.Time `json:"exportedAt"`
	// Issuer is the auth server's issuer, since a subject is a stable identifier only together
	// with its issuer (OpenID Connect Core 1.0 section 5.7).
	Issuer                   string                                `json:"issuer"`
	Identifiers              UserExportIdentifiersResponse         `json:"identifiers"`
	User                     UserResponse                          `json:"user"`
	Attributes               []UserAttributeResponse               `json:"attributes"`
	Groups                   []UserExportGroupResponse             `json:"groups"`
	Permissions              []PermissionResponse                  `json:"permissions"`
	Roles                    []UserExportRoleResponse              `json:"roles"`
	Consents                 []UserConsentResponse                 `json:"consents"`
	Sessions                 []UserSessionDetailResponse           `json:"sessions"`
	RememberedBrowsers       []UserExportRememberedBrowserResponse `json:"rememberedBrowsers"`
	RefreshTokens            []UserExportRefreshTokenResponse      `json:"refreshTokens"`
	LegalDocumentAcceptances []LegalDocumentAcceptanceResponse     `json:"legalDocumentAcceptances"`
	ProfilePicture           *UserExportProfilePictureResponse     `json:"profilePicture"`
	AuditEvents              []UserExportAuditEventResponse        `json:"auditEvents"`
}

// UserExportRememberedBrowserResponse is one active remembered browser in the user export (#1170
// decisions 6 and 13). Unlike RememberedBrowserResponse returned by
// GET /api/v1/admin/users/{id}/remembered-browsers and GET /api/v1/account/remembered-browsers, it
// carries only the five display fields and omits managementId (a saved copy needs no revocation
// handle) as well as any internal numeric row id, generation counter, session link, raw user
// agent, secret or digest. Entries appear in ascending internal numeric row id order, sorted
// inside the trusted projection before the key is discarded.
type UserExportRememberedBrowserResponse struct {
	BrowserName string     `json:"browserName"`
	BrowserOS   string     `json:"browserOS"`
	CreatedAt   time.Time  `json:"createdAt"`
	LastUsedAt  *time.Time `json:"lastUsedAt"`
	ExpiresAt   time.Time  `json:"expiresAt"`
}

// UserExportAuditEventResponse is one audit event about the user or made by them in the user
// export: the audit log's entry, as GET /api/v1/admin/audit-logs answers it, plus
// ActedByAdministrator (#781 decision 2). An event another user's token made about the user, an
// administrator's on the admin API, does not name them: ActedByAdministrator is true, LoggedInUserID
// is nil and the details carry no logged_in_user. The other user a sign-in on a shared browser
// ended or replaced is not named either: cross_user_session_replaced carries no previous_user_id
// and remembered_browser_forgotten carries no initiating_user_id (#1170 decisions 5 and 12,
// #1172 decision 9). An event the user made keeps whom it acted on, and a client or the recover
// command named as the actor stays, since neither is a person.
type UserExportAuditEventResponse struct {
	AuditLogResponse
	ActedByAdministrator bool `json:"actedByAdministrator"`
}

// UserExportIdentifiersResponse is what the user is known by, to search older audit rows and the
// logs with: the row id, the subject, the email address, and EmailDigest, the SHA-256 hex digest
// of that address, which is how an audit entry about an address records it.
type UserExportIdentifiersResponse struct {
	Username       string `json:"username,omitempty"`
	UsernameDigest string `json:"usernameDigest,omitempty"`
	ID             int64  `json:"id"`
	Subject        string `json:"subject"`
	Email          string `json:"email"`
	EmailDigest    string `json:"emailDigest"`
}

// UserExportGroupResponse is one group the user is a member of, as GET /api/v1/admin/users/{id}/groups
// answers it, with the attributes, permissions and roles the user gets through it, each list in id
// order.
type UserExportGroupResponse struct {
	GroupResponse
	Attributes  []GroupAttributeResponse `json:"attributes"`
	Permissions []PermissionResponse     `json:"permissions"`
	Roles       []UserExportRoleResponse `json:"roles"`
}

// UserExportRoleResponse is one role the user holds directly or through a group in the user
// export: its identifier, description and permissions, in permission id order, and nothing more
// (no row id, timestamps, holder counts or token switches; #1116 decision 24).
type UserExportRoleResponse struct {
	RoleIdentifier string               `json:"roleIdentifier"`
	Description    string               `json:"description"`
	Permissions    []PermissionResponse `json:"permissions"`
}

// UserExportProfilePictureResponse is the user's profile picture: its content type and the image
// itself, which JSON carries as standard base64.
type UserExportProfilePictureResponse struct {
	ContentType string `json:"contentType"`
	Data        []byte `json:"data"`
}

// UserExportRefreshTokenResponse is one refresh token the auth server holds for the user in the
// user export, rotated-out and revoked ones included (#781 decision 4). ClientName and
// ClientNameUnverified are the client's name as a consent shows it. MaxLifetime is set on an
// Offline token, SessionIdentifier on a session-bound (Refresh) one. JTI is the id the audit events
// name as refresh_token_jti; the token itself is never stored. Revoked is true when the token's own
// row, its authorization code or its rotation family is marked revoked.
//
// IPAddress, UserAgent and AuthenticatedAt are the sign-in the token came from. A code-flow token
// takes all three from its authorization code. A password-grant token has no code, so its address
// and browser are empty, and its AuthenticatedAt is when the password was checked, which its row
// keeps through every rotation and so can differ from IssuedAt; it is nil only where nothing is
// stored.
type UserExportRefreshTokenResponse struct {
	ClientIdentifier     string     `json:"clientIdentifier"`
	ClientName           string     `json:"clientName"`
	ClientNameUnverified bool       `json:"clientNameUnverified"`
	Scope                string     `json:"scope"`
	Type                 string     `json:"type"`
	IssuedAt             *time.Time `json:"issuedAt"`
	ExpiresAt            *time.Time `json:"expiresAt"`
	MaxLifetime          *time.Time `json:"maxLifetime"`
	SessionIdentifier    string     `json:"sessionIdentifier"`
	JTI                  string     `json:"jti"`
	Revoked              bool       `json:"revoked"`
	IPAddress            string     `json:"ipAddress"`
	UserAgent            string     `json:"userAgent"`
	AuthenticatedAt      *time.Time `json:"authenticatedAt"`
}

// UserRecoveryCodesResponse exposes only the status of the current set.
type UserRecoveryCodesResponse struct {
	Total     int  `json:"total"`
	Remaining int  `json:"remaining"`
	LockedOut bool `json:"lockedOut"`
}
