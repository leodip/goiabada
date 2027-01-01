package api

import (
	"time"
)

// URIProblemResponse is one rule a stored client URI breaks: the rule name and the sentence a save
// would refuse that URI with, in the caller's language (#712 decision 4).
type URIProblemResponse struct {
	Rule    string `json:"rule"`
	Message string `json:"message"`
}

// RedirectURIResponse is a client's redirect URI as this API publishes it.
//
// It exists because ClientResponse used to carry record.RedirectURI directly. That is a
// persistence row: it declares no json tags, so its keys reached the wire in Go's own spelling
// ("Id", "URI", "ClientId") inside a body whose every other key is lowerCamelCase, and its
// sql.NullTime CreatedAt arrived as {"Time":"0001-01-01T00:00:00Z","Valid":false} where a NULL
// column should read null. No released openapi.yaml has ever described that shape; every published
// contract declares the lowerCamelCase keys below, so a client generated from one was broken on
// exactly this position until it moved here. Adding a field to the persistence row must no longer
// change the wire (#350).
type RedirectURIResponse struct {
	ID        int64                `json:"id"`
	CreatedAt *time.Time           `json:"createdAt"`
	URI       string               `json:"uri"`
	ClientID  int64                `json:"clientId"`
	Problems  []URIProblemResponse `json:"problems"`
}

// PostLogoutRedirectURIResponse is one of a client's sign-out redirect URIs as this API publishes
// it: an address a sign-out may send the browser back to, the post_logout_redirect_uri of OpenID
// Connect RP-Initiated Logout 1.0. Its shape is RedirectURIResponse's, so a consumer reads both
// lists alike, and the type is its own so that neither list's shape can change the other's (#147).
type PostLogoutRedirectURIResponse struct {
	ID        int64                `json:"id"`
	CreatedAt *time.Time           `json:"createdAt"`
	URI       string               `json:"uri"`
	ClientID  int64                `json:"clientId"`
	Problems  []URIProblemResponse `json:"problems"`
}

// AccountReturnURIResponse is one of a client's Account return URIs as this API publishes it: an
// address an authserver-hosted account card may send the browser back to (#1275). Its shape
// matches RedirectURIResponse and PostLogoutRedirectURIResponse.
type AccountReturnURIResponse struct {
	ID        int64                `json:"id"`
	CreatedAt *time.Time           `json:"createdAt"`
	URI       string               `json:"uri"`
	ClientID  int64                `json:"clientId"`
	Problems  []URIProblemResponse `json:"problems"`
}

// WebOriginResponse is a client's allowed web origin as this API publishes it, and is here for the
// same reason as RedirectURIResponse above (#350).
type WebOriginResponse struct {
	ID        int64      `json:"id"`
	CreatedAt *time.Time `json:"createdAt"`
	Origin    string     `json:"origin"`
	ClientID  int64      `json:"clientId"`
}

// ClientSecretRotationStatusResponse reports whether a staged secret rotation is pending for
// admin-console-client (#1033). It carries timestamps and readiness flags only, never any secret
// value or secret-derived digest.
type ClientSecretRotationStatusResponse struct {
	Pending                      bool       `json:"pending"`
	StartedAt                    time.Time  `json:"startedAt"`
	StagedLastUsedAt             *time.Time `json:"stagedLastUsedAt,omitempty"`
	StagedSignInVerifiedAt       *time.Time `json:"stagedSignInVerifiedAt,omitempty"`
	CurrentLastUsedAt            *time.Time `json:"currentLastUsedAt,omitempty"`
	CurrentSignInVerifiedAt      *time.Time `json:"currentSignInVerifiedAt,omitempty"`
	CurrentUsedSinceStagedSignIn bool       `json:"currentUsedSinceStagedSignIn"`
	StagedUsedSinceCurrentSignIn bool       `json:"stagedUsedSinceCurrentSignIn"`
	ReadyToComplete              bool       `json:"readyToComplete"`
	SafeToCancel                 bool       `json:"safeToCancel"`
}

type ClientResponse struct {
	ID               int64      `json:"id"`
	CreatedAt        *time.Time `json:"createdAt"`
	UpdatedAt        *time.Time `json:"updatedAt"`
	ClientIdentifier string     `json:"clientIdentifier"`
	Description      string     `json:"description"`
	WebsiteURL       string     `json:"websiteUrl"`
	// WebsiteURLProblems, PrivacyPolicyURLProblems and TermsOfServiceURLProblems report the current
	// link rule a stored legacy value breaks, always [] when it conforms (#973).
	WebsiteURLProblems []URIProblemResponse `json:"websiteUrlProblems"`
	// PrivacyPolicyURL and TermsOfServiceURL are the app's own privacy policy and terms of service,
	// linked from the consent screen whenever set (#622 decision 12); empty when it has none.
	PrivacyPolicyURL          string               `json:"privacyPolicyUrl"`
	PrivacyPolicyURLProblems  []URIProblemResponse `json:"privacyPolicyUrlProblems"`
	TermsOfServiceURL         string               `json:"termsOfServiceUrl"`
	TermsOfServiceURLProblems []URIProblemResponse `json:"termsOfServiceUrlProblems"`
	DisplayName               string               `json:"displayName"`
	Enabled                   bool                 `json:"enabled"`
	ConsentRequired           bool                 `json:"consentRequired"`
	// RememberConsent is whether a user's earlier approval may skip the consent screen for this
	// client, as stored. It is always true for a confidential client, which every writer keeps on;
	// a public client starts with it off (#711 decisions 4 and 6).
	RememberConsent bool `json:"rememberConsent"`
	// BackchannelLogoutURI is where the auth server POSTs a logout token when a session the client
	// was on ends, empty when it has none, and BackchannelLogoutSessionRequired whether the client
	// requires the session identifier in every logout token (OpenID Connect Back-Channel Logout 1.0
	// section 2.2). Both change only through UpdateClientBackchannelLogoutRequest (#784 decision 9).
	BackchannelLogoutURI             string `json:"backchannelLogoutUri"`
	BackchannelLogoutSessionRequired bool   `json:"backchannelLogoutSessionRequired"`
	// BackchannelLogoutURIProblems reports the new rules a stored back-channel logout URI breaks
	// (invalid_syntax), always present and [] when the client has no URI or it is fine (#712 decision 10).
	BackchannelLogoutURIProblems []URIProblemResponse `json:"backchannelLogoutUriProblems"`
	// DPoPBoundAccessTokens is "Require DPoP for token requests" (RFC 9449 section 5.2's
	// dpop_bound_access_tokens): while it is on, the client's token requests need a DPoP proof, and
	// it is refused the implicit response types that return an access token. It changes only through
	// UpdateClientDPoPRequest, or at dynamic client registration (#42 decisions 12 and 13).
	DPoPBoundAccessTokens bool `json:"dpopBoundAccessTokens"`
	// CreatedViaDCR is read-only on purpose. It records that the client registered itself through
	// /connect/register, which is a fact about where the client came from rather than a setting, so
	// UpdateClientSettingsRequest deliberately does not carry it and neither an administrator nor the
	// client itself can clear the marking. The setting an administrator does get is ConsentRequired
	// (#108).
	CreatedViaDCR bool `json:"createdViaDcr"`
	// AdministrativeScopesAllowed is read-only here too: whether the client may request the
	// administrative authserver scopes on a user's behalf, true for the admin console's client
	// whatever its row holds. Only UpdateClientAdministrativeScopesRequest, on its own route
	// reserved to authserver:manage, changes it; the create request and the settings save carry no
	// such field, so no caller sets or clears it by accident (#499 decisions 4 and 5).
	AdministrativeScopesAllowed bool `json:"administrativeScopesAllowed"`
	// TrustedFirstParty is read-only here too: whether the client may call Tier-2 Account API
	// endpoints for non-administrator users and, when confidential, skip mandatory
	// authserver:manage-account consent when ConsentRequired is off (#1278). Off by default on
	// every client including admin-console-client. Only UpdateClientTrustedFirstPartyRequest, on
	// its own route reserved to authserver:manage, changes it.
	TrustedFirstParty bool `json:"trustedFirstParty"`
	// BrandID is the brand the client's pages are drawn in, or null when it has no brand of its
	// own and follows whichever brand is the default. It changes only through
	// UpdateClientBrandRequest (#812 decisions 1 and 2).
	BrandID         *int64 `json:"brandId"`
	ShowLogo        bool   `json:"showLogo"`
	ShowDisplayName bool   `json:"showDisplayName"`
	ShowDescription bool   `json:"showDescription"`
	ShowWebsiteURL  bool   `json:"showWebsiteUrl"`
	IsPublic        bool   `json:"isPublic"`
	// TokenEndpointAuthMethod is read-only: the token_endpoint_auth_method a confidential client
	// registered through /connect/register, client_secret_basic or client_secret_post, which it must
	// authenticate with, the other being refused; empty for a client not held to one method, which
	// accepts both. Neither the API nor the console sets it, and the switch to public clears it
	// (#708 decision 5).
	TokenEndpointAuthMethod  string `json:"tokenEndpointAuthMethod"`
	IsSystemLevelClient      bool   `json:"isSystemLevelClient"`
	AuthorizationCodeEnabled bool   `json:"authorizationCodeEnabled"`
	ClientCredentialsEnabled bool   `json:"clientCredentialsEnabled"`
	PKCERequired             *bool  `json:"pkceRequired"`
	// ImplicitGrantEnabled: nil = use global setting, true = enabled, false = disabled
	// SECURITY NOTE: Implicit flow is deprecated in OAuth 2.1
	ImplicitGrantEnabled *bool `json:"implicitGrantEnabled"`
	// ResourceOwnerPasswordCredentialsEnabled: nil = use global setting, true = enabled, false = disabled
	// RFC 6749 Section 4.3
	// SECURITY NOTE: ROPC is deprecated in OAuth 2.1 due to credential exposure risks
	ResourceOwnerPasswordCredentialsEnabled *bool    `json:"resourceOwnerPasswordCredentialsEnabled"`
	TokenExpirationInSeconds                int      `json:"tokenExpirationInSeconds"`
	RefreshTokenOfflineIdleTimeoutInSeconds int      `json:"refreshTokenOfflineIdleTimeoutInSeconds"`
	RefreshTokenOfflineMaxLifetimeInSeconds int      `json:"refreshTokenOfflineMaxLifetimeInSeconds"`
	IncludeOpenIDConnectClaimsInAccessToken string   `json:"includeOpenIDConnectClaimsInAccessToken"`
	IncludeOpenIDConnectClaimsInIDToken     string   `json:"includeOpenIDConnectClaimsInIdToken"`
	DefaultACRLevel                         string   `json:"defaultAcrLevel"`
	DisabledSignInMethods                   []string `json:"disabledSignInMethods"`
	// AllowRememberedBrowser is the client's stored participation choice in the deployment's
	// remembered-browser policy, returned as stored rather than computed against the global switch
	// or sign-in conditions (#1168 decision 4).
	AllowRememberedBrowser bool                  `json:"allowRememberedBrowser"`
	RedirectURIs           []RedirectURIResponse `json:"redirectURIs"`
	// PostLogoutRedirectURIs is the client's sign-out list, null when the answer did not load it
	// and [] when it is empty, as RedirectURIs is (#147).
	PostLogoutRedirectURIs []PostLogoutRedirectURIResponse `json:"postLogoutRedirectURIs"`
	// AccountReturnURIs is the client's Account return URIs list, null when the answer did not load
	// it and [] when it is empty, as RedirectURIs and PostLogoutRedirectURIs are (#1275).
	AccountReturnURIs []AccountReturnURIResponse `json:"accountReturnURIs"`
	WebOrigins        []WebOriginResponse        `json:"webOrigins"`
	// SecretRotation is read-only and populated only for admin-console-client when a staged secret
	// rotation is pending (#1033); omitted for every other client and when no rotation is pending.
	SecretRotation *ClientSecretRotationStatusResponse `json:"secretRotation,omitempty"`
}

type GetClientsResponse struct {
	Clients []ClientResponse `json:"clients"`
}

// ClientSignInMethod describes a primary method and whether excluding it would
// remove the deployment's only method or setup route for a level.
type ClientSignInMethod struct {
	ID       string `json:"id"`
	Required bool   `json:"required"`
}

// ClientGlobalSettingsResponse is the installation defaults a client can inherit and the
// remembered-browser policy status for this client, returned beside client on
// GET /api/v1/admin/clients/{id} so a clients administrator needs no read of the settings (#1131,
// #1168, #1110 decision 10).
type ClientGlobalSettingsResponse struct {
	SignInMethods                           []ClientSignInMethod `json:"signInMethods"`
	PKCERequired                            bool                 `json:"pkceRequired"`
	ImplicitFlowEnabled                     bool                 `json:"implicitFlowEnabled"`
	ResourceOwnerPasswordCredentialsEnabled bool                 `json:"resourceOwnerPasswordCredentialsEnabled"`
	TokenExpirationInSeconds                int                  `json:"tokenExpirationInSeconds"`
	RefreshTokenOfflineIdleTimeoutInSeconds int                  `json:"refreshTokenOfflineIdleTimeoutInSeconds"`
	RefreshTokenOfflineMaxLifetimeInSeconds int                  `json:"refreshTokenOfflineMaxLifetimeInSeconds"`
	IncludeOpenIDConnectClaimsInAccessToken bool                 `json:"includeOpenIDConnectClaimsInAccessToken"`
	IncludeOpenIDConnectClaimsInIDToken     bool                 `json:"includeOpenIDConnectClaimsInIdToken"`
	RememberBrowserEnabled                  bool                 `json:"rememberBrowserEnabled"`
	// RememberBrowserBlockedByPolicy is true when the deployment or this client does not accept
	// password at level 1 and TOTP at level 2 together, or when this client is the built-in admin
	// console client under verify-at-entry administrator verification (#1110 decision 10, #1111).
	RememberBrowserBlockedByPolicy bool `json:"rememberBrowserBlockedByPolicy"`
}

// ClientCallerCanResponse reports which guarded actions on a client the administrative policy lets
// the caller take, returned beside client on GET /api/v1/admin/clients/{id} (#1131).
type ClientCallerCanResponse struct {
	Change                       bool `json:"change"`
	ReadOrReplaceSecret          bool `json:"readOrReplaceSecret"`
	SwitchAdministrativeScopes   bool `json:"switchAdministrativeScopes"`
	SwitchTrustedFirstParty      bool `json:"switchTrustedFirstParty"`
	SetBackchannelLogoutURI      bool `json:"setBackchannelLogoutUri"`
	AddAuthServerToIntrospection bool `json:"addAuthServerToIntrospection"`
}

type GetClientResponse struct {
	Client         ClientResponse               `json:"client"`
	GlobalSettings ClientGlobalSettingsResponse `json:"globalSettings"`
	CallerCan      ClientCallerCanResponse      `json:"callerCan"`
}

// GetClientSecretResponse is GET /clients/{id}/secret's answer, the client's secret decrypted, or
// empty for a client that holds none. It is the one response that carries a client secret:
// ClientResponse carried it on the detail until #402 moved it here, so that admin-read, which
// reaches the detail and not this route, receives no credential (#403).
type GetClientSecretResponse struct {
	ClientSecret string `json:"clientSecret"`
}

type CreateClientRequest struct {
	ClientIdentifier         string `json:"clientIdentifier"`
	Description              string `json:"description"`
	DisplayName              string `json:"displayName"`
	AuthorizationCodeEnabled bool   `json:"authorizationCodeEnabled"`
	ClientCredentialsEnabled bool   `json:"clientCredentialsEnabled"`
	// AllowRememberedBrowser is optional: nil or absent defaults to true; explicit false opts the
	// new client out (#1168 decision 4).
	AllowRememberedBrowser *bool `json:"allowRememberedBrowser,omitempty"`
}

type CreateClientResponse struct {
	Client ClientResponse `json:"client"`
}

// ExpectedClientSettings carries the client's main settings and controlling mode/flow flags as the
// caller last read them from GET /api/v1/admin/clients/{id}. PUT /api/v1/admin/clients/{id}
// compares every field byte-for-byte under the administrators' and client row locks before writing
// (#1202 decision 6).
type ExpectedClientSettings struct {
	ClientIdentifier         string   `json:"clientIdentifier"`
	Description              string   `json:"description"`
	WebsiteURL               string   `json:"websiteUrl"`
	PrivacyPolicyURL         string   `json:"privacyPolicyUrl"`
	TermsOfServiceURL        string   `json:"termsOfServiceUrl"`
	DisplayName              string   `json:"displayName"`
	Enabled                  bool     `json:"enabled"`
	ConsentRequired          bool     `json:"consentRequired"`
	RememberConsent          bool     `json:"rememberConsent"`
	ShowLogo                 bool     `json:"showLogo"`
	ShowDisplayName          bool     `json:"showDisplayName"`
	ShowDescription          bool     `json:"showDescription"`
	ShowWebsiteURL           bool     `json:"showWebsiteUrl"`
	DefaultACRLevel          string   `json:"defaultAcrLevel"`
	DisabledSignInMethods    []string `json:"disabledSignInMethods"`
	AllowRememberedBrowser   bool     `json:"allowRememberedBrowser"`
	IsPublic                 bool     `json:"isPublic"`
	AuthorizationCodeEnabled bool     `json:"authorizationCodeEnabled"`
}

type UpdateClientSettingsRequest struct {
	ClientIdentifier string `json:"clientIdentifier" put:"required"`
	Description      string `json:"description" put:"required"`
	WebsiteURL       string `json:"websiteUrl" put:"required"`
	// Like WebsiteURL, changed document links must be HTTP(S) URLs in RFC 3986 syntax with a
	// host, no user information and at most 256 characters. Fragments are allowed. Send a stored
	// value verbatim to keep it or "" to remove it.
	PrivacyPolicyURL  string `json:"privacyPolicyUrl" put:"required"`
	TermsOfServiceURL string `json:"termsOfServiceUrl" put:"required"`
	DisplayName       string `json:"displayName" put:"required"`
	Enabled           bool   `json:"enabled" put:"required"`
	ConsentRequired   bool   `json:"consentRequired" put:"required"`
	// RememberConsent is optional: nil, or absent from the JSON, keeps the stored value, so a script
	// that saves settings without it changes nothing. A value is applied to a public client, and a
	// confidential client is stored and answered as on whatever is sent (#711 decisions 4 to 6).
	RememberConsent *bool  `json:"rememberConsent,omitempty" put:"optional"`
	ShowLogo        bool   `json:"showLogo" put:"required"`
	ShowDisplayName bool   `json:"showDisplayName" put:"required"`
	ShowDescription bool   `json:"showDescription" put:"required"`
	ShowWebsiteURL  bool   `json:"showWebsiteUrl" put:"required"`
	DefaultACRLevel string `json:"defaultAcrLevel,omitempty" put:"optional"`
	// AllowRememberedBrowser is optional: nil or absent preserves the stored value; explicit true
	// or false updates it (#1168 decision 4).
	AllowRememberedBrowser *bool `json:"allowRememberedBrowser,omitempty" put:"optional"`
	// Omitting the list or sending null keeps the current exclusions. An empty list restores inheritance.
	DisabledSignInMethods *[]string `json:"disabledSignInMethods,omitempty" put:"optional"`
	// ExpectedSettings is the client's settings and controlling mode/flow flags as read from
	// GET /api/v1/admin/clients/{id}; required on every update (#1202 decision 6).
	ExpectedSettings *ExpectedClientSettings `json:"expectedSettings,omitempty" put:"required"`
}

// UpdateClientAuthenticationRequest is used to change a client's
// public/confidential mode and (for confidential) its client secret.
// Validation and encryption are handled by the auth server.
type UpdateClientAuthenticationRequest struct {
	IsPublic     bool   `json:"isPublic" put:"required"`
	ClientSecret string `json:"clientSecret,omitempty" put:"conditional"`
}

// UpdateClientOAuth2FlowsRequest is used to change which OAuth2 flows
// are enabled for a client. Validation and security are handled by the auth server.
type UpdateClientOAuth2FlowsRequest struct {
	AuthorizationCodeEnabled bool `json:"authorizationCodeEnabled" put:"required"`
	ClientCredentialsEnabled bool `json:"clientCredentialsEnabled" put:"required"`
	// PKCERequired: nil = use global setting, true = required, false = optional
	PKCERequired *bool `json:"pkceRequired" put:"nullable"`
	// ImplicitGrantEnabled: nil = use global setting, true = enabled, false = disabled
	// SECURITY NOTE: Implicit flow is deprecated in OAuth 2.1
	ImplicitGrantEnabled *bool `json:"implicitGrantEnabled" put:"nullable"`
	// ResourceOwnerPasswordCredentialsEnabled: nil = use global setting, true = enabled, false = disabled
	// RFC 6749 Section 4.3
	// SECURITY NOTE: ROPC is deprecated in OAuth 2.1 due to credential exposure risks
	ResourceOwnerPasswordCredentialsEnabled *bool `json:"resourceOwnerPasswordCredentialsEnabled" put:"nullable"`
}

// UpdateClientRedirectURIsRequest is used to replace the full set of
// redirect URIs for a client. The auth server validates and applies
// add/remove operations accordingly.
//
// ExpectedRedirectURIs is the list as the caller last read it, and is required: absent or null
// is refused, [] means the caller read an empty list. The save answers 409 CONCURRENT_UPDATE when
// the stored list differs from it, so a save from an outdated page cannot undo another's change.
// No omitempty, so an empty list still puts the key on the wire (#428).
type UpdateClientRedirectURIsRequest struct {
	RedirectURIs         []string `json:"redirectURIs" put:"required"`
	ExpectedRedirectURIs []string `json:"expectedRedirectURIs" put:"required"`
}

// UpdateClientPostLogoutRedirectURIsRequest replaces the full set of a client's sign-out redirect
// URIs, on PUT /clients/{id}/post-logout-redirect-uris, under the rules of the redirect URI save.
//
// ExpectedPostLogoutRedirectURIs is the list as the caller last read it, required and compared as
// ExpectedRedirectURIs is: absent or null is refused, [] means the caller read an empty list, and
// the save answers 409 CONCURRENT_UPDATE when the stored list differs from it (#147).
type UpdateClientPostLogoutRedirectURIsRequest struct {
	PostLogoutRedirectURIs         []string `json:"postLogoutRedirectURIs" put:"required"`
	ExpectedPostLogoutRedirectURIs []string `json:"expectedPostLogoutRedirectURIs" put:"required"`
}

// UpdateClientAccountReturnURIsRequest replaces the full set of a client's Account return URIs, on
// PUT /clients/{id}/account-return-uris, under the same rules as sign-out redirect URIs (#1275).
//
// ExpectedAccountReturnURIs is the list as the caller last read it, required and compared as
// ExpectedPostLogoutRedirectURIs is: absent or null is refused, [] means the caller read an empty
// list, and the save answers 409 CONCURRENT_UPDATE when the stored list differs from it.
type UpdateClientAccountReturnURIsRequest struct {
	AccountReturnURIs         []string `json:"accountReturnURIs" put:"required"`
	ExpectedAccountReturnURIs []string `json:"expectedAccountReturnURIs" put:"required"`
}

// UpdateClientBackchannelLogoutRequest sets a client's back-channel logout settings, on PUT
// /clients/{id}/backchannel-logout (#784 decision 9, #1127 decision 16). BackchannelLogoutSessionRequired
// is always required, and BackchannelLogoutURI is required unless KeepBackchannelLogoutURI is true,
// so a body that leaves the URI out without asking to keep it cannot clear it by accident:
// BackchannelLogoutURI is the URI (or "" for none), KeepBackchannelLogoutURI keeps whatever URI
// the auth server holds (resolved under the client's row lock), and BackchannelLogoutSessionRequired
// is whether the client requires the session identifier in every logout token. Setting or changing
// the URI takes authserver:manage; clearing it, keeping it, or changing the flag alone takes either
// clients scope (#784 decision 15).
type UpdateClientBackchannelLogoutRequest struct {
	BackchannelLogoutURI             *string `json:"backchannelLogoutUri,omitempty" put:"conditional"`
	KeepBackchannelLogoutURI         bool    `json:"keepBackchannelLogoutUri,omitempty" put:"optional"`
	BackchannelLogoutSessionRequired *bool   `json:"backchannelLogoutSessionRequired" put:"required"`
}

// UpdateClientWebOriginsRequest is used to replace the full set of
// web origins for a client. The auth server validates and applies
// add/remove operations accordingly.
//
// ExpectedWebOrigins is the list as the caller last read it, required as ExpectedRedirectURIs is
// and compared the same way, each value in its canonical form (#428).
type UpdateClientWebOriginsRequest struct {
	WebOrigins         []string `json:"webOrigins" put:"required"`
	ExpectedWebOrigins []string `json:"expectedWebOrigins" put:"required"`
}

// UpdateClientTokensRequest is used to change token-related settings for a client.
// The auth server validates bounds and business rules, persists the changes,
// and performs auditing.
type UpdateClientTokensRequest struct {
	TokenExpirationInSeconds                int    `json:"tokenExpirationInSeconds" put:"required"`
	RefreshTokenOfflineIdleTimeoutInSeconds int    `json:"refreshTokenOfflineIdleTimeoutInSeconds" put:"required"`
	RefreshTokenOfflineMaxLifetimeInSeconds int    `json:"refreshTokenOfflineMaxLifetimeInSeconds" put:"required"`
	IncludeOpenIDConnectClaimsInAccessToken string `json:"includeOpenIDConnectClaimsInAccessToken" put:"required"`
	IncludeOpenIDConnectClaimsInIDToken     string `json:"includeOpenIDConnectClaimsInIdToken" put:"required"`
}

// UpdateClientAdministrativeScopesRequest switches whether a client may request the administrative
// authserver scopes, on PUT /clients/{id}/administrative-scopes. Allowed is a pointer so that a body
// without it, or with null, is refused rather than read as switching the allowance off (#499
// decision 5).
type UpdateClientAdministrativeScopesRequest struct {
	Allowed *bool `json:"allowed" put:"required"`
}

// UpdateClientTrustedFirstPartyRequest switches whether a client is a Trusted First-Party client
// for Tier-2 Account API routes and (when confidential) the AlwaysOwed consent exemption, on
// PUT /clients/{id}/trusted-first-party (#1278). TrustedFirstParty is a pointer so that a body
// without it, or with null, is refused rather than read as switching it off.
type UpdateClientTrustedFirstPartyRequest struct {
	TrustedFirstParty *bool `json:"trustedFirstParty" put:"required"`
}

// UpdateClientDPoPRequest sets a client's "Require DPoP for token requests", on PUT
// /clients/{id}/dpop (#42 decision 12). DPoPBoundAccessTokens is a pointer so that a body without
// it, or with null, is refused rather than read as switching the requirement off. The admin
// console's own client is refused it on.
type UpdateClientDPoPRequest struct {
	DPoPBoundAccessTokens *bool `json:"dpopBoundAccessTokens" put:"required"`
}

// UpdateClientBrandRequest gives a client a brand of its own, on PUT /clients/{id}/brand (#812
// decision 2): the id of a brand, or null to put the client back on the default brand, which it
// then follows when the default changes. The member is required: the auth server refuses a body
// without it rather than read it as null, so it sees the raw body to tell the two apart.
type UpdateClientBrandRequest struct {
	BrandID *int64 `json:"brandId" put:"nullable"`
}

type UpdateClientResponse struct {
	Client ClientResponse `json:"client"`
}

// UpdateClientPermissionsRequest is used to replace the full set of
// permissions assigned to a client. The auth server validates existence
// of permissions, enforces client constraints, applies add/remove ops,
// and performs auditing. ExpectedPermissionIDs is as on UpdateUserPermissionsRequest (#428).
type UpdateClientPermissionsRequest struct {
	PermissionIDs         []int64 `json:"permissionIds" put:"required"`
	ExpectedPermissionIDs []int64 `json:"expectedPermissionIds" put:"required"`
}

type GetClientPermissionsResponse struct {
	Client      ClientResponse       `json:"client"`
	Permissions []PermissionResponse `json:"permissions"`
}

// UpdateClientIntrospectionResourcesRequest replaces the whole list of resources whose tokens a
// client may introspect (#676 decision 14). ExpectedResourceIDs is the list as the caller last read
// it, required as on every list save: [] when it was empty (#428).
type UpdateClientIntrospectionResourcesRequest struct {
	ResourceIDs         []int64 `json:"resourceIds" put:"required"`
	ExpectedResourceIDs []int64 `json:"expectedResourceIds" put:"required"`
}

// GetClientIntrospectionResourcesResponse is a client and the resources whose tokens it may
// introspect. Resources is never null: a client listing nothing answers [].
type GetClientIntrospectionResourcesResponse struct {
	Client    ClientResponse     `json:"client"`
	Resources []ResourceResponse `json:"resources"`
}

// GetClientGroupsResponse is a client and the groups it belongs to in their narrow identity shape
// (id, groupIdentifier, description). Groups is never null: a client in no groups answers [].
type GetClientGroupsResponse struct {
	Client ClientResponse        `json:"client"`
	Groups []LookupGroupResponse `json:"groups"`
}

// UpdateClientGroupsRequest replaces the full set of groups a client belongs to, on
// PUT /api/v1/admin/clients/{id}/groups (#1120 decision 7). ExpectedGroupIDs is the set as the
// caller last read it, required as on every list save: absent or null is refused, [] means the
// caller read no memberships.
type UpdateClientGroupsRequest struct {
	GroupIDs         []int64 `json:"groupIds" put:"required"`
	ExpectedGroupIDs []int64 `json:"expectedGroupIds" put:"required"`
}
