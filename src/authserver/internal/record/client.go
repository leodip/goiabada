package record

import (
	"database/sql"

	"github.com/leodip/goiabada/core/builtin"
)

type Client struct {
	ID        int64        `db:"id" fieldtag:"pk"`
	CreatedAt sql.NullTime `db:"created_at" fieldtag:"dont-update"`
	UpdatedAt sql.NullTime `db:"updated_at"`
	// ClientIdentifier is the client_id the client sends. Tagged dont-update, so the whole-row
	// UpdateClient never writes it: CreateClient writes it, and after that only
	// SetClientIdentifier, which the settings save uses (#710 decision 4). Keeping it out of
	// UpdateClient ensures no whole-row save can touch the identifier.
	ClientIdentifier      string `db:"client_identifier" fieldtag:"dont-update"`
	ClientSecretEncrypted []byte `db:"client_secret_encrypted"`
	Description           string `db:"description"`
	WebsiteURL            string `db:"website_url"`
	// PrivacyPolicyURL and TermsOfServiceURL are the app's own privacy policy and terms of service,
	// which the consent screen links whenever they are set (RFC 7591 section 2, #622 decision 12).
	// Goiabada neither hosts them nor asks for their acceptance. An administrator sets them; dynamic
	// registration stores a policy_uri or tos_uri only when it has the scheme and host of one of the
	// client's redirect URIs.
	PrivacyPolicyURL  string `db:"privacy_policy_url"`
	TermsOfServiceURL string `db:"terms_of_service_url"`
	DisplayName       string `db:"display_name"`
	Enabled           bool   `db:"enabled"`
	ConsentRequired   bool   `db:"consent_required"`
	// CreatedViaDCR records that this client registered itself through /connect/register rather
	// than being created by an administrator. It is the enforced form of what the dcr_ identifier
	// prefix only suggests, and it is what the consent screen's unverified marking reads (#108).
	CreatedViaDCR bool `db:"created_via_dcr"`
	// AdministrativeScopesAllowed is the stored half of a client's allowance to request the
	// administrative authserver scopes on a user's behalf (#499). A decision goes through
	// MayRequestAdministrativeScopes rather than this field: the admin console's client is allowed
	// whatever this holds. Tagged dont-update so the whole-row UpdateClient never writes it: only
	// its dedicated setter writes it, keeping this authserver:manage-only column out of
	// manage-clients section saves.
	AdministrativeScopesAllowed bool `db:"administrative_scopes_allowed" fieldtag:"dont-update"`
	// TrustedFirstParty marks a client opted in to Tier-2 Account API routes for non-administrator
	// users and, when confidential, exempt from mandatory authserver:manage-account consent
	// (userconsent.AlwaysOwed) when ConsentRequired is off (#1278). Off by default on every client
	// including admin-console-client. Tagged dont-update so the whole-row UpdateClient never writes
	// it: only CreateClient and SetClientTrustedFirstParty write it, keeping this
	// authserver:manage-only column out of manage-clients section saves.
	TrustedFirstParty bool `db:"trusted_first_party" fieldtag:"dont-update"`
	// RememberConsent is the stored half of whether a user's earlier approval may skip the consent
	// screen for this client (#711). A decision goes through RemembersConsent rather than this field:
	// a confidential client remembers consent whatever this holds. Every writer still keeps a
	// confidential client's row on, so the row, the admin API's answer and the console agree with
	// what the server does. Tagged dont-update so the whole-row UpdateClient never writes it: a save
	// that loaded the client while it was confidential would otherwise write it on over a switch to
	// public made meanwhile. CreateClient, SetClientRememberConsent and SetClientPublic's transition
	// write it.
	RememberConsent bool `db:"remember_consent" fieldtag:"dont-update"`
	// BackchannelLogoutURI is where the auth server POSTs a logout token when a session this client
	// was on ends (OpenID Connect Back-Channel Logout 1.0 section 2.2), empty for none, and
	// BackchannelLogoutSessionRequired whether the client needs the session identifier in every
	// one (#784 decision 14). Both are tagged dont-update, so the whole-row UpdateClient never
	// writes them: CreateClient and SetClientBackchannelLogout are their only writers, keeping
	// these authserver:manage-only columns out of manage-clients section saves (#784 decision 15).
	BackchannelLogoutURI             string `db:"backchannel_logout_uri" fieldtag:"dont-update"`
	BackchannelLogoutSessionRequired bool   `db:"backchannel_logout_session_required" fieldtag:"dont-update"`
	// DPoPBoundAccessTokens is "Require DPoP for token requests", RFC 9449 section 5.2's
	// dpop_bound_access_tokens: while it is on, a token request from this client without a DPoP
	// proof is refused, and the authorization endpoint refuses it the response types that return an
	// access token (#42 decisions 12 and 13). Tagged dont-update, so the whole-row UpdateClient never
	// writes it: CreateClient and SetClientDPoPBoundAccessTokens are its only writers, keeping it
	// independent of whole-row section saves.
	DPoPBoundAccessTokens bool `db:"dpop_bound_access_tokens" fieldtag:"dont-update"`
	// TokenEndpointAuthMethod is the token_endpoint_auth_method a confidential client registered
	// through dynamic client registration, client_secret_basic or client_secret_post, and empty for
	// every client not held to one method: public clients, clients an administrator created, the
	// admin console's client, and every client registered before the column existed (#708 decision
	// 3). Tagged dont-update, so the whole-row UpdateClient never writes it: a save made from a copy
	// read earlier would write back a method cleared since. CreateClient writes it, and
	// SetClientPublic's transition clears it.
	TokenEndpointAuthMethod string `db:"token_endpoint_auth_method" fieldtag:"dont-update"`
	// BrandID is the brand this client's pages are drawn in, or NULL to follow the default brand,
	// whichever it is at the time (#812 decision 1). Tagged dont-update, so the whole-row
	// UpdateClient never writes it: a save made from a copy read earlier would write back a brand
	// changed since. SetClientBrand assigns it under the settings row's lock, and a brand's deletion
	// clears it under that lock on the clients it moves. CreateClient writes what the record carries,
	// which every create path leaves empty: a new client starts on the default.
	BrandID                  sql.NullInt64 `db:"brand_id" fieldtag:"dont-update"`
	ShowLogo                 bool          `db:"show_logo"`
	ShowDisplayName          bool          `db:"show_display_name"`
	ShowDescription          bool          `db:"show_description"`
	ShowWebsiteURL           bool          `db:"show_website_url"`
	IsPublic                 bool          `db:"is_public"`
	AuthorizationCodeEnabled bool          `db:"authorization_code_enabled"`
	ClientCredentialsEnabled bool          `db:"client_credentials_enabled"`
	// PKCERequired overrides global setting if set.
	// nil = use global setting, true = PKCE required, false = PKCE optional
	PKCERequired *bool `db:"pkce_required"`
	// ImplicitGrantEnabled overrides global implicit flow setting if set.
	// SECURITY NOTE: Implicit flow is deprecated in OAuth 2.1.
	// nil = use global setting, true = implicit grant enabled, false = implicit grant disabled
	ImplicitGrantEnabled *bool `db:"implicit_grant_enabled"`
	// ResourceOwnerPasswordCredentialsEnabled overrides global ROPC setting if set.
	// RFC 6749 Section 4.3
	// SECURITY NOTE: ROPC is deprecated in OAuth 2.1 due to credential exposure risks.
	// nil = use global setting, true = enabled, false = disabled
	ResourceOwnerPasswordCredentialsEnabled *bool    `db:"resource_owner_password_credentials_enabled"`
	TokenExpirationInSeconds                int      `db:"token_expiration_in_seconds"`
	RefreshTokenOfflineIdleTimeoutInSeconds int      `db:"refresh_token_offline_idle_timeout_in_seconds"`
	RefreshTokenOfflineMaxLifetimeInSeconds int      `db:"refresh_token_offline_max_lifetime_in_seconds"`
	IncludeOpenIDConnectClaimsInAccessToken string   `db:"include_open_id_connect_claims_in_access_token"`
	IncludeOpenIDConnectClaimsInIDToken     string   `db:"include_open_id_connect_claims_in_id_token"`
	DefaultACRLevel                         ACRLevel `db:"default_acr_level"`
	// AllowRememberedBrowser stores whether this client opts in to the deployment's remembered
	// browser policy (#1168 decision 2). The column defaults to false so upgraded clients
	// (including the admin console), dynamically registered clients, and older writers stay strict.
	// Freshly seeded admin console clients and new clients created through the Admin API default to true.
	AllowRememberedBrowser bool          `db:"allow_remembered_browser"`
	DisabledSignInMethods  string        `db:"disabled_sign_in_methods"`
	Permissions            []Permission  `db:"-"`
	RedirectURIs           []RedirectURI `db:"-"`
	// PostLogoutRedirectURIs are the client's sign-out redirect URIs, never read at sign-in (#147).
	PostLogoutRedirectURIs []PostLogoutRedirectURI `db:"-"`
	// AccountReturnURIs are the client's Account return URIs for authserver account cards (#1275).
	AccountReturnURIs []AccountReturnURI `db:"-"`
	WebOrigins        []WebOrigin        `db:"-"`
}

func (c *Client) IsSystemLevelClient() bool {
	systemLevelClients := []string{
		builtin.AdminConsoleClientIdentifier,
	}
	for _, systemLevelClient := range systemLevelClients {
		if c.ClientIdentifier == systemLevelClient {
			return true
		}
	}
	return false
}

// MayRequestAdministrativeScopes reports whether this client may obtain one of the administrative
// authserver scopes on a user's behalf: the admin console's client, by its built-in identifier, or
// a client whose stored allowance says yes (#499 decision 5). The identifier arm is what keeps a
// hand-edited row from locking administrators out of the admin console; the stored value is still
// set for that client, on upgrade and in the first-run seed, so what the API answers and the
// console shows agree with what the server does.
func (c *Client) MayRequestAdministrativeScopes() bool {
	return c.ClientIdentifier == builtin.AdminConsoleClientIdentifier || c.AdministrativeScopesAllowed
}

// IsTrustedFirstParty reports whether this client is opted in as a Trusted First-Party client
// (#1278). The admin console's built-in client is never Trusted First-Party, even if a hand-edited
// row has trusted_first_party set.
func (c *Client) IsTrustedFirstParty() bool {
	return !c.IsSystemLevelClient() && c.TrustedFirstParty
}

// RemembersConsent reports whether a user's stored consent may stand in for the consent screen for
// this client: always for a confidential client, and for a public client only when an
// administrator turned Remember consent on (#711 decisions 1 and 2). A public client has no secret,
// so nothing proves an authorization request comes from it rather than from another app using its
// client ID; RFC 8252 section 8.6 and RFC 6749 section 10.2 say such a request SHOULD be processed as
// if no previous request had been approved unless the client's identity can be proven.
func (c *Client) RemembersConsent() bool {
	return !c.IsPublic || c.RememberConsent
}

// NameForUsers returns the name a user is shown for this client, by the consent screen, the
// redirect-blocked page and the account pages, and whether that name is the client's own claim
// about itself rather than something an administrator vouched for. RFC 7591 section 5 requires all
// client metadata be treated as self-asserted, so a name a client chose for itself is shown as a
// claim, never as an attestation (#108).
//
// The precedence is about the provenance of the NAME, not about how trustworthy the client is: an
// administrator who reviewed a self-registered client and gave it a display name has vouched for
// that name, so the marking drops with it. The client itself cannot reach either of the first two
// rungs, because it cannot set DisplayName and cannot clear created_via_dcr.
//
// The password and OTP screens show the identifier instead (authflow's getClientDisplayInfo): a
// warning repeated on three screens stops being read, and consent is the one sign-in screen where
// the user grants authority.
func (c *Client) NameForUsers() (name string, unverified bool) {
	if c.ShowDisplayName && c.DisplayName != "" {
		return c.DisplayName, false // an administrator named it
	}
	if c.CreatedViaDCR && c.Description != "" {
		return c.Description, true // the client named itself
	}
	return c.ClientIdentifier, false
}

// DescriptionForUsers returns the description shown beneath NameForUsers's name: empty unless an
// administrator chose to show it, and empty when that name is unverified, since the name is then
// the description and would be shown twice (#108).
func (c *Client) DescriptionForUsers() string {
	if !c.ShowDescription {
		return ""
	}
	if _, unverified := c.NameForUsers(); unverified {
		return ""
	}
	return c.Description
}

// IsPKCERequired returns whether PKCE is required for this client.
// A public client always requires PKCE, whatever the client-level override and the global
// setting say. Otherwise the client-level override, when set, takes precedence over the
// global setting.
//
// The public arm comes first because a public client presents no credential at the token
// endpoint, so the code's binding to a verifier is the only thing tying the redemption back
// to the ceremony that produced it. Without it an attacker who strips code_challenge from the
// authorization request gets a code bound to nothing and can spend it against a client that
// authenticates with nothing (RFC 9700 section 4.8.1). Removing this line reopens that, and it
// reopens it silently: the two ways in are an explicit false override on a public client and a
// nil column while the global setting is off.
//
// Neither state is reachable through a supported writer any more, and the arm is kept all the
// same. Every writer normalizes a public client to an explicit true, /connect/register included,
// and migration 000033 repaired every public row that already held false or NULL. What is left
// is a row no writer here produced: one inserted directly, one restored from a backup taken
// before the migration, or one a future writer forgets to normalize. This arm is what makes the
// server's answer independent of all of them, which is why it is the enforcement and the column
// is only the display (#245).
func (c *Client) IsPKCERequired(globalPKCERequired bool) bool {
	if c.IsPublic {
		return true
	}
	if c.PKCERequired != nil {
		return *c.PKCERequired
	}
	return globalPKCERequired
}

// ApplyPublicClientInvariants forces the two columns a public client is not allowed to contradict:
// client credentials off, and PKCE an explicit true. It leaves a confidential client untouched. One
// definition, called by every writer that can persist those columns, because the defect it closes
// was the same rule living at one write site and not the others (#245, #428).
//
// Both are storage-side corrections rather than enforcement: the token endpoint already refuses
// client credentials for a public client, and IsPKCERequired already requires its PKCE, whatever
// these columns hold. What they buy is that the row, the API response built from it and the admin
// console's rendering of it all say what the server will actually do. A stale true or a nil
// pkce_required is handed straight back to a reader, and under a deployment whose global PKCE
// setting is off, nil renders as "inherit from the global setting (currently: optional)", which is
// the display lie #245 closed.
//
// A caller's own PKCE value is not read for a public client: it is normalized rather than refused,
// so the two public-client rules behave the same way. It is not silent, because every writer
// answers with the stored client and a caller who sent false reads back true.
func (c *Client) ApplyPublicClientInvariants() {
	if !c.IsPublic {
		return
	}
	c.ClientCredentialsEnabled = false
	pkceRequired := true
	c.PKCERequired = &pkceRequired
}

// IsImplicitGrantEnabled returns whether implicit grant is enabled for this client,
// taking into account both the client-level override and global settings.
// If the client has an explicit setting, it takes precedence over the global setting.
// SECURITY NOTE: Implicit flow is deprecated in OAuth 2.1.
func (c *Client) IsImplicitGrantEnabled(globalImplicitFlowEnabled bool) bool {
	if c.ImplicitGrantEnabled != nil {
		return *c.ImplicitGrantEnabled
	}
	return globalImplicitFlowEnabled
}

// IsResourceOwnerPasswordCredentialsEnabled returns whether ROPC grant is enabled for this client,
// taking into account both the client-level override and global settings.
// If the client has an explicit setting, it takes precedence over the global setting.
// RFC 6749 Section 4.3
// SECURITY NOTE: ROPC is deprecated in OAuth 2.1 due to credential exposure risks.
func (c *Client) IsResourceOwnerPasswordCredentialsEnabled(globalROPCEnabled bool) bool {
	if c.ResourceOwnerPasswordCredentialsEnabled != nil {
		return *c.ResourceOwnerPasswordCredentialsEnabled
	}
	return globalROPCEnabled
}

// IsRefreshIssuingFlowEnabled returns whether the flow that minted a refresh token is enabled for
// this client: the password grant for a token it issued, resolved against the global setting as the
// password grant resolves it, and the authorization code flow otherwise. A refresh is governed by
// that switch (#250), and introspection answers a token the switch refuses as inactive.
func (c *Client) IsRefreshIssuingFlowEnabled(isROPC bool, globalROPCEnabled bool) bool {
	if isROPC {
		return c.IsResourceOwnerPasswordCredentialsEnabled(globalROPCEnabled)
	}
	return c.AuthorizationCodeEnabled
}

// HasBrowserSignIn reports whether this client has a browser sign-in flow: its authorization code
// flow is on, or its implicit flow is on by its own setting or the global one (#909 decision 3).
// Authorization code and implicit are the complete set of flows that sign a user in through a
// browser; whether the client has a redirect URI registered is not part of this rule.
func (c *Client) HasBrowserSignIn(globalImplicitFlowEnabled bool) bool {
	return c.AuthorizationCodeEnabled || c.IsImplicitGrantEnabled(globalImplicitFlowEnabled)
}

// resolveOfflineLifetime returns the client's own lifetime in seconds when above 0, or the global
// setting otherwise (#911). Both offline refresh token lifetimes follow this rule, so issuance and
// the client tokens save read them through the methods below rather than repeating it.
func resolveOfflineLifetime(clientValue int, globalValue int) int {
	if clientValue > 0 {
		return clientValue
	}
	return globalValue
}

// OfflineIdleTimeoutInSeconds returns this client's effective offline refresh token idle timeout
// in seconds: the client's own value when above 0, or the global setting otherwise (#911).
func (c *Client) OfflineIdleTimeoutInSeconds(globalIdleTimeoutInSeconds int) int {
	return resolveOfflineLifetime(c.RefreshTokenOfflineIdleTimeoutInSeconds, globalIdleTimeoutInSeconds)
}

// OfflineMaxLifetimeInSeconds returns this client's effective offline refresh token maximum
// lifetime in seconds: the client's own value when above 0, or the global setting otherwise (#911).
func (c *Client) OfflineMaxLifetimeInSeconds(globalMaxLifetimeInSeconds int) int {
	return resolveOfflineLifetime(c.RefreshTokenOfflineMaxLifetimeInSeconds, globalMaxLifetimeInSeconds)
}
