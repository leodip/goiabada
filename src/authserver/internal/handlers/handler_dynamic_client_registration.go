package handlers

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/leodip/goiabada/authserver/internal/apiresponse"
	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/encryption"
	"github.com/leodip/goiabada/authserver/internal/middleware"
	"github.com/leodip/goiabada/authserver/internal/oidc"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/authserver/internal/urlmatch"
	"github.com/leodip/goiabada/authserver/internal/uuid"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/inputvalidation"
	"github.com/leodip/goiabada/core/logging"
	"github.com/leodip/goiabada/core/loopback"
	"github.com/leodip/goiabada/core/oauth"
	"github.com/leodip/goiabada/core/rfc3986"
	"github.com/leodip/goiabada/core/securerandom"
)

// dynamicClientRegistrationDatabase is what RFC 7591 registration needs: the client, redirect URIs
// and sign-out redirect URIs it creates, and the transaction that makes them one write.
type dynamicClientRegistrationDatabase interface {
	CreateClient(ctx context.Context, tx *sql.Tx, client *record.Client) error
	CreateRedirectURI(ctx context.Context, tx *sql.Tx, redirectURI *record.RedirectURI) error
	CreatePostLogoutRedirectURI(ctx context.Context, tx *sql.Tx, postLogoutRedirectURI *record.PostLogoutRedirectURI) error
	RunInTransaction(ctx context.Context, fn func(tx *sql.Tx) error) error
}

// clientNameMaxLength bounds a registration's client_name, in inputvalidation.TextLength's
// characters, at the description the admin API's client create and update take at most
// (handler_api_clients.go).
const clientNameMaxLength = 100

// HandleDynamicClientRegistrationPost implements RFC 7591 §3 Client Registration Endpoint
func HandleDynamicClientRegistrationPost(
	database dynamicClientRegistrationDatabase,
	auditLogger AuditLogger,
	dataCipher *encryption.DataCipher,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {
		settings, ok := reqctx.SettingsFrom(r.Context())
		if !ok {
			apiresponse.LogInternalServerError(r, reqctx.ErrNoSettings)
			writeDCRError(w, r, "server_error", "Internal server error", http.StatusInternalServerError)
			return
		}

		// 1. Check if DCR is enabled (RFC 7591 §3)
		if !settings.DynamicClientRegistrationEnabled {
			refuseDCR(w, r, "access_denied", "Dynamic client registration is not enabled", http.StatusForbidden)
			return
		}

		// 2. Parse request (RFC 7591 §3.1)
		var req oidc.DynamicClientRegistrationRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			description := "Invalid request body"
			if named, ok := dcrMemberTypeRefusal(err); ok {
				description = named
			}
			refuseDCR(w, r, oidc.DCRErrorInvalidClientMetadata, description, http.StatusBadRequest)
			return
		}

		// 3. Apply defaults (RFC 7591 §2)
		applyDCRDefaults(&req)

		// 4. Validate request
		if err := validateDCRRequest(&req); err != nil {
			refuseDCR(w, r, oidc.DCRErrorInvalidClientMetadata, err.Error(), http.StatusBadRequest)
			return
		}

		// 5. Validate redirect URIs (RFC 7591 §5)
		if err := validateDCRRedirectURIs(&req); err != nil {
			refuseDCR(w, r, oidc.DCRErrorInvalidRedirectURI, err.Error(), http.StatusBadRequest)
			return
		}

		// 5b. Validate the sign-out redirect URIs under the same rules (#147 decision 7). A refusal is
		// invalid_client_metadata, not invalid_redirect_uri: OpenID Connect Dynamic Client
		// Registration 1.0 section 3.3 keeps that code for redirect_uris, and a registrant's library
		// would point its developer at the wrong field.
		if err := validateDCRPostLogoutRedirectURIs(&req); err != nil {
			refuseDCR(w, r, oidc.DCRErrorInvalidClientMetadata, err.Error(), http.StatusBadRequest)
			return
		}

		// 5c. Refuse a back-channel logout URI the client could not be sent to, rather than drop it as
		// a policy_uri is dropped: an app believing it registered a URI it did not would never hear
		// of a logout (#784 decision 10).
		if err := validateDCRBackchannelLogout(&req); err != nil {
			refuseDCR(w, r, oidc.DCRErrorInvalidClientMetadata, err.Error(), http.StatusBadRequest)
			return
		}
		// The flag is stored only with a URI: Back-Channel Logout 1.0 section 2.2 makes it a
		// statement about the tokens sent there.
		backchannelLogoutSessionRequired := req.BackchannelLogoutURI != "" && bool(req.BackchannelLogoutSessionRequired)

		// 5d. Keep the privacy policy and terms of service only on a redirect URI's scheme and host
		// (RFC 7591 section 5), dropping either otherwise and registering the client all the same
		// (#622 decision 12). Refusing them would break, on upgrade, every client whose legal pages
		// live on another host than its redirect URIs, every native and loopback client among them,
		// since these fields were ignored until now.
		policyURI := keptDCRDocumentURI(req.PolicyURI, req.RedirectURIs)
		tosURI := keptDCRDocumentURI(req.TOSURI, req.RedirectURIs)

		// 6. Generate client identifier (RFC 7591 §3.2.1)
		clientIdentifier := generateDCRClientIdentifier()

		// 7. Determine if public or confidential client
		isPublic := req.TokenEndpointAuthMethod == "none"

		// 8. Generate client secret for confidential clients (RFC 7591 §3.2.1)
		var clientSecretEncrypted []byte
		var clientSecret string

		if !isPublic {
			clientSecret = securerandom.String(60)
			var err error
			clientSecretEncrypted, err = dataCipher.Encrypt(clientSecret)
			if err != nil {
				apiresponse.LogInternalServerError(r, errs.Wrap(err, "DCR: failed to encrypt client secret"))
				writeDCRError(w, r, "server_error", "Internal server error", http.StatusInternalServerError)
				return
			}
		}

		// 9. Create client model
		implicitGrantEnabled, ropcEnabled := false, false
		client := &record.Client{
			ClientIdentifier:      clientIdentifier,
			ClientSecretEncrypted: clientSecretEncrypted,
			Description:           req.ClientName,
			PrivacyPolicyURL:      policyURI,
			TermsOfServiceURL:     tosURI,
			// Written here, at creation; SetClientBackchannelLogout is their only other writer.
			BackchannelLogoutURI:             req.BackchannelLogoutURI,
			BackchannelLogoutSessionRequired: backchannelLogoutSessionRequired,
			// "Require DPoP for token requests", as the registration asked (RFC 9449 section 5.2),
			// written here, at creation; SetClientDPoPBoundAccessTokens is its only other writer.
			DPoPBoundAccessTokens: bool(req.DPoPBoundAccessTokens),
			IsPublic:              isPublic,
			// The method a confidential client registered, which it is held to; empty for a public
			// client, which sends no secret (#708 decision 3). Written here, at creation; the
			// switch to public is its only other writer, and clears it.
			TokenEndpointAuthMethod: registeredTokenEndpointAuthMethod(req.TokenEndpointAuthMethod),
			Enabled:                 true,
			// A self-registered client is one nobody here has vetted, and RFC 7591 section 5
			// requires all of its metadata be treated as self-asserted. Consent is the only
			// control that binds such a client's identity to the user's authority, so it is on
			// by default: RFC 6749 section 10.2 says the server SHOULD engage the resource owner
			// to identify a client it cannot authenticate. An administrator who has reviewed a
			// specific client can untick it on the client settings page. Turning this back off
			// by default makes every self-registered client silently grantable for any scope the
			// user holds (#108).
			ConsentRequired: true,
			// The same section says the server SHOULD NOT process repeated authorization requests
			// without active resource owner interaction for a client it cannot authenticate, so
			// a public registration also stores Remember consent off: a user's earlier approval
			// does not skip the consent screen for it (RFC 8252 section 8.6). A confidential one
			// authenticates and stores it on, as every confidential client does (#711).
			RememberConsent: !isPublic,
			// Self-registered clients start strict until an administrator opts them in; DCR ignores
			// unsupported metadata and never advertises this private choice (RFC 7591 section 2,
			// #1168 decision 2).
			AllowRememberedBrowser: false,
			// Set here and nowhere else. Nothing on the update path can change it, deliberately:
			// it is a fact about where the client came from, not a trust setting (#108).
			CreatedViaDCR:            true,
			AuthorizationCodeEnabled: containsGrantType(req.GrantTypes, oidc.GrantTypeAuthorizationCode),
			ClientCredentialsEnabled: containsGrantType(req.GrantTypes, oidc.GrantTypeClientCredentials),
			// The two legacy flows are off on the client itself, not left to inherit. A
			// registration can't ask for either, since validateDCRRequest refuses implicit and
			// password, but a client whose switch is unset follows the global setting, so turning
			// either flow on under Admin, General handed it to every client anyone had registered,
			// whatever its registration said. An administrator who has reviewed one can still turn
			// a flow on for it, on its OAuth2 flows tab.
			ImplicitGrantEnabled:                    &implicitGrantEnabled,
			ResourceOwnerPasswordCredentialsEnabled: &ropcEnabled,
			DefaultACRLevel:                         record.ACRLevel2Optional,
			IncludeOpenIDConnectClaimsInAccessToken: record.ThreeStateSettingDefault.String(),
			IncludeOpenIDConnectClaimsInIDToken:     record.ThreeStateSettingDefault.String(),
			// Token expiration settings use global defaults from settings
			TokenExpirationInSeconds:                settings.TokenExpirationInSeconds,
			RefreshTokenOfflineIdleTimeoutInSeconds: settings.RefreshTokenOfflineIdleTimeoutInSeconds,
			RefreshTokenOfflineMaxLifetimeInSeconds: settings.RefreshTokenOfflineMaxLifetimeInSeconds,
		}

		// A public client always requires PKCE and never holds client credentials, and the
		// server enforces both whatever the columns hold. They are written all the same, through
		// the one rule every writer of a public client applies, so the row, the admin API's
		// response and the admin console's page say what the server does (#245). validateDCRRequest
		// has already refused a public client asking for client_credentials, so here it only sets
		// PKCE (#428).
		client.ApplyPublicClientInvariants()

		// 10. Save the client, its redirect URIs and its sign-out redirect URIs as one write (#428,
		// #147). Everything the request can be refused for was decided above, so a failure here is
		// the server's, and the transaction is what leaves no half-registered client behind: a
		// client row whose URIs were not all written, holding a secret its requester never
		// received. The body is safe to rerun after a deadlock: CreateClient reassigns the id and
		// timestamps on each attempt, each URI row is built inside it, and it writes nothing to the
		// response.
		err := database.RunInTransaction(r.Context(), func(tx *sql.Tx) error {
			if err := database.CreateClient(r.Context(), tx, client); err != nil {
				return errs.Wrap(err, "DCR: unable to create the client")
			}
			for _, uri := range req.RedirectURIs {
				redirectURI := &record.RedirectURI{
					ClientID: client.ID,
					URI:      uri,
				}
				if err := database.CreateRedirectURI(r.Context(), tx, redirectURI); err != nil {
					return errs.Wrap(err, "DCR: unable to create a redirect URI")
				}
			}
			for _, uri := range req.PostLogoutRedirectURIs {
				postLogoutRedirectURI := &record.PostLogoutRedirectURI{
					ClientID: client.ID,
					URI:      uri,
				}
				if err := database.CreatePostLogoutRedirectURI(r.Context(), tx, postLogoutRedirectURI); err != nil {
					return errs.Wrap(err, "DCR: unable to create a sign-out redirect URI")
				}
			}
			return nil
		})
		if err != nil {
			apiresponse.LogInternalServerError(r, err)
			// One answer whichever write failed, since the whole registration was undone.
			writeDCRError(w, r, "server_error", "Failed to register client", http.StatusInternalServerError)
			return
		}

		// What the stored client can do, which the answer and the audit entry both report.
		grantTypes := registeredGrantTypes(client)

		// 11. Audit log, after the commit, so an event never records a client that does not exist
		auditLogger.Log(r.Context(), audit.EventDynamicClientRegistration, map[string]interface{}{
			"client_id":         client.ID,
			"client_identifier": client.ClientIdentifier,
			"grant_types":       grantTypes,
			"is_public":         isPublic,
			// The answer's method, none for a public client: the audit log keeps what a client
			// registered as after a switch to public clears it from the client (#708 decision 7).
			"token_endpoint_auth_method": req.TokenEndpointAuthMethod,
			"ip":                         middleware.ClientIP(r),
		})

		// 12. Build response (RFC 7591 §3.2.1)
		response := oidc.DynamicClientRegistrationResponse{
			ClientID:                clientIdentifier,
			ClientIDIssuedAt:        time.Now().Unix(),
			ClientSecretExpiresAt:   0, // Never expires
			RedirectURIs:            req.RedirectURIs,
			PostLogoutRedirectURIs:  req.PostLogoutRedirectURIs,
			TokenEndpointAuthMethod: req.TokenEndpointAuthMethod,
			// The stored client's, not the request's (RFC 7591 section 3.2.1, #708 decisions 4 and 6).
			GrantTypes:    grantTypes,
			ResponseTypes: registeredResponseTypes(client),
			ClientName:    req.ClientName,
			// What was stored, so a dropped value is absent (RFC 7591 section 3.2.1).
			PolicyURI: policyURI,
			TOSURI:    tosURI,
			// Stored on every registration, so always echoed (#42 decision 12).
			DPoPBoundAccessTokens: bool(req.DPoPBoundAccessTokens),
		}
		// Both settings whenever a URI was stored, the flag even when false (RFC 7591 section 3.2.1).
		if req.BackchannelLogoutURI != "" {
			response.BackchannelLogoutURI = req.BackchannelLogoutURI
			response.BackchannelLogoutSessionRequired = &backchannelLogoutSessionRequired
		}

		// Only include secret for confidential clients (RFC 7591 §3.2.1)
		if !isPublic {
			response.ClientSecret = clientSecret
		}

		// 13. Send response
		writeDCRResponse(w, r, response)
	}
}

// applyDCRDefaults applies RFC 7591 §2 default values
func applyDCRDefaults(req *oidc.DynamicClientRegistrationRequest) {
	// Default token_endpoint_auth_method (RFC 7591 §2)
	if req.TokenEndpointAuthMethod == "" {
		req.TokenEndpointAuthMethod = "client_secret_basic"
	}

	// Default grant_types (RFC 7591 §2)
	if len(req.GrantTypes) == 0 {
		req.GrantTypes = []string{oidc.GrantTypeAuthorizationCode.String()}
	}
}

// validateDCRRequest validates request per RFC 7591 §2
func validateDCRRequest(req *oidc.DynamicClientRegistrationRequest) error {
	// Validate token_endpoint_auth_method
	allowedAuthMethods := map[string]bool{
		"none":                true,
		"client_secret_basic": true,
		"client_secret_post":  true,
	}
	if !allowedAuthMethods[req.TokenEndpointAuthMethod] {
		return errs.Errorf("unsupported token_endpoint_auth_method: %s", req.TokenEndpointAuthMethod)
	}

	// Validate grant_types against the grant table's registrable trait (#437)
	for _, gt := range req.GrantTypes {
		if !oidc.GrantType(gt).Registrable() {
			return errs.Errorf("unsupported grant_type: %s", gt)
		}
	}

	// RFC 6749 section 4.4: the client credentials grant MUST only be used by confidential
	// clients, and RFC 7591 section 2.1 names refusing such an inconsistent registration with
	// invalid_client_metadata as the way to honour its SHOULD. Refused rather than substituted:
	// dropping the grant would answer a client_credentials-only request with a 201 for a client
	// holding no usable grant, a silent success hiding the registrant's bug. The token endpoint
	// refuses the grant for a public client anyway; this keeps the row from saying otherwise
	// (#428).
	if req.TokenEndpointAuthMethod == "none" && containsGrantType(req.GrantTypes, oidc.GrantTypeClientCredentials) {
		return errs.Errorf("a public client (token_endpoint_auth_method none) cannot use the client_credentials grant")
	}

	// RFC 7591 section 2.1: the server SHOULD keep a client from registering into an inconsistent
	// state. Only authorization_code and client_credentials enable a flow, so a registration naming
	// neither, refresh_token alone, would create a client that could never get a token. Refused
	// rather than answered with an empty list, which would be a 201 for a client that can do
	// nothing (#708 decision 4).
	if !containsGrantType(req.GrantTypes, oidc.GrantTypeAuthorizationCode) &&
		!containsGrantType(req.GrantTypes, oidc.GrantTypeClientCredentials) {
		return errs.Errorf("grant_types enables no flow: refresh_token alone cannot get a token. Include authorization_code or client_credentials")
	}

	// client_name is written to clients.description, so it takes the bound every description
	// write through the admin API takes, 100, and not the column's 128. At 128 a registration
	// could store a description the client's own Settings tab then refused to save, blocking
	// every save of that tab until an administrator shortened it.
	if inputvalidation.TextLength(req.ClientName) > clientNameMaxLength {
		return errs.Errorf("client_name cannot exceed %d characters", clientNameMaxLength)
	}

	// client_name is written to clients.description, the same column the admin API refuses
	// angle brackets in, so every write path to it applies one rule and a self-registered
	// client cannot hold markup the admin API would have refused (#275). RFC 7591 section
	// 3.2.2 defines invalid_client_metadata for a rejected metadata value, and the caller
	// answers with it. The message is English like the handler's other refusals: DCR errors
	// are protocol responses and are not localized.
	if inputvalidation.ContainsAngleBrackets(req.ClientName) {
		return errs.Errorf("client_name cannot contain the characters < or >")
	}

	return nil
}

// validateDCRRedirectURIs validates redirect URIs per RFC 7591 §5
func validateDCRRedirectURIs(req *oidc.DynamicClientRegistrationRequest) error {
	// Check if redirect URIs are required
	requiresRedirectURIs := containsGrantType(req.GrantTypes, oidc.GrantTypeAuthorizationCode)

	if requiresRedirectURIs && len(req.RedirectURIs) == 0 {
		return errs.Errorf("redirect_uris required for authorization_code grant type")
	}

	return validateDCRURIList(req.RedirectURIs, req.TokenEndpointAuthMethod == "none", redirectURIField)
}

// validateDCRPostLogoutRedirectURIs validates a registration's sign-out redirect URIs under the
// redirect URI rules — apart from reserved query parameter names, which apply to redirect_uris
// only (#712 decision 2) — client-type table included (#147 decision 7). The field is optional
// whatever the grant types, as redirect_uris is when the authorization code flow isn't asked for.
func validateDCRPostLogoutRedirectURIs(req *oidc.DynamicClientRegistrationRequest) error {
	return validateDCRURIList(req.PostLogoutRedirectURIs, req.TokenEndpointAuthMethod == "none", postLogoutRedirectURIField)
}

// validateDCRBackchannelLogout refuses a registration's backchannel_logout_uri when it breaks OpenID
// Connect Back-Channel Logout 1.0 section 2.2 as #784 decision 6 settles it for a self-registered
// client, urlmatch.CheckBackchannelLogoutURI with no http: https only, whatever the client type,
// since nobody has vetted the client and an anonymous registrant may not ask for the token in the
// clear. Beside it and after it, the URI must also be valid RFC 3986 absolute-URI syntax (#712
// decisions 9 and 10). It is refused too on a registration with no authorization_code grant, the
// only flow a registration can ask for that signs users in, as the admin API refuses it on a client
// with no such flow: such a client has no session to end. An empty URI is no URI.
//
// Each description names the field. The length, userinfo, RFC 3986 syntax and grant-type
// refusals leave the URI out, and the https-only and malformed-URI refusals leave it out whenever
// the raw URI contains "@" (#1034).
func validateDCRBackchannelLogout(req *oidc.DynamicClientRegistrationRequest) error {
	uri := req.BackchannelLogoutURI
	if uri == "" {
		return nil
	}
	switch urlmatch.CheckBackchannelLogoutURI(uri, false) {
	case urlmatch.BackchannelLogoutURIAcceptable:
	case urlmatch.BackchannelLogoutURITooLong:
		return errs.Errorf("backchannel_logout_uri cannot exceed %d bytes", urlmatch.BackchannelLogoutURIMaxBytes)
	case urlmatch.BackchannelLogoutURISchemeNotHTTP, urlmatch.BackchannelLogoutURIPlainHTTP:
		if urlmatch.OmitURIInRefusal(uri) {
			return errs.Errorf("backchannel_logout_uri must use https on a self-registered client")
		}
		return errs.Errorf("backchannel_logout_uri must use https on a self-registered client: %s", uri)
	case urlmatch.BackchannelLogoutURIUserinfo:
		return errs.Errorf("backchannel_logout_uri cannot carry a user name or password")
	default:
		if urlmatch.OmitURIInRefusal(uri) {
			return errs.Errorf("backchannel_logout_uri must be an absolute URI that names a host, with no fragment, well-formed percent-escapes and no characters a URI excludes")
		}
		return errs.Errorf("backchannel_logout_uri must be an absolute URI that names a host, with no fragment, well-formed percent-escapes and no characters a URI excludes: %s", uri)
	}
	// RFC 3986 section 4.3 absolute-URI syntax, checked beside CheckBackchannelLogoutURI and after
	// it so older rules keep their refusals, and without repeating the URI (#712 decisions 9 and 10).
	if !rfc3986.IsAbsoluteURI(uri) {
		return errs.Errorf("backchannel_logout_uri must be valid RFC 3986 syntax (percent-encode spaces, non-ASCII characters and brackets outside an IPv6 address)")
	}
	if !containsGrantType(req.GrantTypes, oidc.GrantTypeAuthorizationCode) {
		return errs.Errorf("backchannel_logout_uri needs the authorization_code grant type: a client that signs no users in has no session to end")
	}
	return nil
}

// dcrMemberTypeRefusal names the field when a registration body could not be read only because a
// member held a value of the wrong type, which #784 decision 10 and #42 decision 12 refuse naming
// the field: backchannel_logout_uri is a string, and backchannel_logout_session_required and
// dpop_bound_access_tokens booleans, null included, whose refusal names its member. Any other
// unreadable body keeps the plain description, so ok is false.
func dcrMemberTypeRefusal(err error) (description string, ok bool) {
	var notABoolean *oidc.NotABooleanError
	if errors.As(err, &notABoolean) {
		return notABoolean.Member + " must be a boolean", true
	}
	var typeErr *json.UnmarshalTypeError
	if errors.As(err, &typeErr) && typeErr.Field == "backchannel_logout_uri" {
		return "backchannel_logout_uri must be a string", true
	}
	return "", false
}

// dcrURIField names the registration field a list of URIs came in, the way a refusal names it, so
// a registrant learns which of the two lists to change, and which list CheckRedirectURIRules runs
// for.
type dcrURIField struct {
	// entry is one value of the list, such as "redirect_uri".
	entry string
	// list is the field itself, such as "redirect_uris".
	list string
	// uriList identifies the list for urlmatch.CheckRedirectURIRules (reserved query parameter
	// names apply to redirect_uris only).
	uriList urlmatch.RedirectURIList
}

var (
	redirectURIField = dcrURIField{
		entry:   "redirect_uri",
		list:    "redirect_uris",
		uriList: urlmatch.RedirectURIListRedirect,
	}
	// The entry spelling carries the field's own name, so every refusal of a sign-out redirect URI
	// names post_logout_redirect_uris, as decision 7 asks.
	postLogoutRedirectURIField = dcrURIField{
		entry:   "post_logout_redirect_uris entry",
		list:    "post_logout_redirect_uris",
		uriList: urlmatch.RedirectURIListPostLogout,
	}
)

// validateDCRURIList applies the bounds and the per-URI rules to one of a registration's URI lists.
// Each list is bounded on its own: the sign-out list's 60 are counted apart from the redirect URIs.
func validateDCRURIList(uris []string, isPublic bool, field dcrURIField) error {
	// The bounds are the admin API's too, since they are facts about storage rather than about
	// the door, and every refusal names the field, so an integrator learns the one thing to change
	// (#428). RFC 7591 sets no bound of its own.
	if len(uris) > record.RedirectURIsMaxPerClient {
		return errs.Errorf("%s cannot hold more than %d entries", field.list, record.RedirectURIsMaxPerClient)
	}

	seen := make(map[string]bool, len(uris))
	for _, uri := range uris {
		// Bytes, before parsing, so an overlong value is never parsed, and not echoed: the
		// refusal names the bound instead of repeating a value that broke it.
		if len(uri) > record.RedirectURIMaxBytes {
			return errs.Errorf("a %s cannot exceed %d bytes", field.entry, record.RedirectURIMaxBytes)
		}
		// A repeat would be stored as a second row, and a save removing the URI would then
		// leave the other copy live. Matching at the authorization endpoint and at sign-out is
		// exact, so the comparison here is too.
		if seen[uri] {
			if urlmatch.OmitURIInRefusal(uri) {
				return errs.Errorf("%s is listed more than once", field.entry)
			}
			return errs.Errorf("%s is listed more than once: %s", field.entry, uri)
		}
		seen[uri] = true
		if err := validateRedirectURI(uri, isPublic, field); err != nil {
			return err
		}
	}

	return nil
}

// keptDCRDocumentURI returns a registration's policy_uri or tos_uri when it is kept, and "" when it
// is dropped. It is kept when it is an absolute http or https URL naming a host, of at most
// clientDocumentURIMaxLength characters, carrying none of the characters RFC 3986 excludes, whose
// scheme and host are those of one of the redirect URIs: RFC 7591 section 5 says the server SHOULD
// check that they are, since a client could otherwise have the consent screen link a page of its
// choosing as its own. Schemes and hosts compare without regard to case (RFC 3986 sections 3.1 and
// 3.2.2), and the port is no part of the host. The redirect URIs were validated before this runs.
func keptDCRDocumentURI(uri string, redirectURIs []string) string {
	if uri == "" || inputvalidation.TextLength(uri) > clientDocumentURIMaxLength || strings.ContainsAny(uri, excludedURIChars) {
		return ""
	}
	parsed, err := url.Parse(uri)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Hostname() == "" {
		return ""
	}
	for _, redirectURI := range redirectURIs {
		redirect, err := url.Parse(redirectURI)
		if err != nil {
			continue
		}
		if strings.EqualFold(redirect.Scheme, parsed.Scheme) && strings.EqualFold(redirect.Hostname(), parsed.Hostname()) {
			return uri
		}
	}
	return ""
}

// clientDocumentURIMaxLength bounds a kept policy_uri or tos_uri at the 256 characters the admin API
// takes for a client's privacy policy and terms of service URLs, their columns' width.
const clientDocumentURIMaxLength = 256

// excludedURIChars are the characters RFC 3986 excludes from URIs, kept here for policy_uri and
// tos_uri in keptDCRDocumentURI (#712 decision 11). The two redirect URI lists use the full RFC
// 3986 absolute-URI grammar check through urlmatch.CheckRedirectURIRules instead.
const excludedURIChars = "<>\"{}|\\^` "

// deniedRedirectURISchemes are schemes a redirect URI may not use. Three groups, and the
// reason differs per group, which is why they are commented separately rather than merged
// into one anonymous list.
var deniedRedirectURISchemes = map[string]bool{
	// Script or local execution.
	"javascript": true, "data": true, "vbscript": true,
	"file": true, "blob": true, "about": true,
	// Browser-internal schemes. Not app callbacks, and view-source is a navigation
	// primitive.
	"chrome": true, "chrome-extension": true, "moz-extension": true,
	"view-source": true, "filesystem": true, "resource": true,
	// Network protocols a browser cannot deliver an authorization response to. ftp is the
	// one that matters: without it, a public client could register a remote callback, which
	// is exactly what the loopback restriction above exists to prevent.
	"ftp": true, "ftps": true, "ws": true, "wss": true,
	"gopher": true, "telnet": true,
}

// validateRedirectURI validates a single redirect URI per RFC 7591 §5, or a single sign-out
// redirect URI, which gets every check except reserved query parameter names (#147 decision 7,
// #712 decision 2); field names which in the refusal.
//
// Check order (#712 decision 8): parse, absolute URI, userinfo, scheme denylist, plain http off
// loopback, RFC 3986 syntax, reserved query parameter names (redirect_uris only), then the
// client-type rules.
func validateRedirectURI(uri string, isPublic bool, field dcrURIField) error {
	parsed, err := url.ParseRequestURI(uri)
	if err != nil {
		// A password holding a space or a character such as ^ is what fails the parse, so the
		// refusal, which refuseDCR also logs, names the credentials rather than repeating them
		// (#712 decision 19). Any other text containing "@" leaves the URI out (#1034).
		if urlmatch.HasHTTPUserinfo(uri) {
			return errs.Errorf("an http or https %s cannot carry a user name or password", field.entry)
		}
		if urlmatch.OmitURIInRefusal(uri) {
			return errs.Errorf("invalid %s format", field.entry)
		}
		return errs.Errorf("invalid %s format: %s", field.entry, uri)
	}

	// RFC 6749 section 3.1.2 requires an absolute-URI (RFC 3986 section 4.3) and forbids a
	// fragment. The shared predicate checks both, and also refuses an http or https URI with
	// no host, which is a value the grammar admits but a browser resolves to somewhere else
	// entirely. Without it, "//evil.example/cb" and "https:///evil.example/cb" register
	// cleanly and are later emitted verbatim into a Location, handing the authorization code
	// to that host.
	//
	// This is one of three intakes rather than the only one. The admin API applies the same
	// predicate, and the authorization endpoint applies it to the requested URI before
	// matching, which is what covers rows stored before any of these rules existed. Keep the
	// rule in the predicate rather than here, so the three cannot drift (#122).
	if !urlmatch.IsAbsoluteRedirectURI(uri) {
		if urlmatch.OmitURIInRefusal(uri) {
			return errs.Errorf("%s must be an absolute URI: a scheme is required, a fragment is not permitted, percent-escapes must be well formed, and an http or https URI must name a host", field.entry)
		}
		return errs.Errorf("%s must be an absolute URI: a scheme is required, a fragment is not permitted, percent-escapes must be well formed, and an http or https URI must name a host: %s", field.entry, uri)
	}

	problems := urlmatch.CheckRedirectURIRules(uri, field.uriList)

	// RFC 9110 section 4.2.4 forbids generating userinfo in http or https URIs. Ordered ahead of
	// the scheme denylist, plain-http and grammar checks, and leaves the URI out of the refusal
	// so a password is never repeated in the response or the Warn log (#712 decisions 6 and 8).
	if len(problems) > 0 && problems[0].Rule == urlmatch.RedirectURIRuleUserinfo {
		return errs.Errorf("an http or https %s cannot carry a user name or password", field.entry)
	}

	// Schemes that cannot receive an authorization response, or that execute script.
	//
	// This denylist cannot be the primary defence and is not one: the verified markup
	// payload used the scheme "x", which no list of names would catch. The RFC 3986 grammar
	// check below is what stops that class. This gate stops the schemes that are valid RFC
	// 3986 syntax, such as javascript: and ftp:.
	if deniedRedirectURISchemes[strings.ToLower(parsed.Scheme)] {
		if urlmatch.OmitURIInRefusal(uri) {
			return errs.Errorf("%s scheme %q is not permitted", field.entry, parsed.Scheme)
		}
		return errs.Errorf("%s scheme %q is not permitted: %s", field.entry, parsed.Scheme, uri)
	}

	// RFC 9700 section 2.6: http only on the loopback interface (RFC 8252 section 7.3),
	// whatever the client type. The rule is the predicate the admin API applies too, so the
	// two intakes cannot drift (#575). Its host comparison is exact: this used to be a
	// strings.HasPrefix test, which accepted any host merely starting with a loopback name,
	// localhost.attacker.com included, in both client-type branches below (#105).
	if loopback.IsPlainHTTPOff(uri) {
		if urlmatch.OmitURIInRefusal(uri) {
			return errs.Errorf("http %s must use the loopback hosts 127.0.0.1, [::1] or localhost", field.list)
		}
		return errs.Errorf("http %s must use the loopback hosts 127.0.0.1, [::1] or localhost: %s", field.list, uri)
	}

	// RFC 3986 section 4.3 absolute-URI grammar (replacing the narrower excluded-characters
	// check for the two URI lists) and, for redirect_uris, reserved authorization response query
	// parameter names. Checked ahead of the client-type branches, with the field, rule and any
	// reserved name before the URI so ConformErrorDescription keeps them when truncating a
	// long URI (#712 decisions 2, 8, 13 and 15).
	for _, problem := range problems {
		switch problem.Rule {
		case urlmatch.RedirectURIRuleInvalidSyntax:
			if urlmatch.OmitURIInRefusal(uri) {
				return errs.Errorf("%s must be valid RFC 3986 syntax (percent-encode spaces, non-ASCII characters and brackets outside an IPv6 address)", field.entry)
			}
			return errs.Errorf("%s must be valid RFC 3986 syntax (percent-encode spaces, non-ASCII characters and brackets outside an IPv6 address): %s", field.entry, uri)
		case urlmatch.RedirectURIRuleReservedQueryParameter:
			if urlmatch.OmitURIInRefusal(uri) {
				return errs.Errorf("%s cannot use reserved query parameter %s (code, state, error, error_description and iss are reserved for authorization responses)", field.entry, problem.Parameter)
			}
			return errs.Errorf("%s cannot use reserved query parameter %s (code, state, error, error_description and iss are reserved for authorization responses): %s", field.entry, problem.Parameter, uri)
		}
	}

	// For public clients (MCP use case), only allow loopback http or custom schemes.
	if isPublic {
		// Allow loopback HTTP (MCP use case); any other host was refused above.
		if parsed.Scheme == "http" {
			return nil
		}

		// Allow custom schemes (native apps)
		if parsed.Scheme != "https" {
			return nil
		}

		// Reject HTTPS for public clients registered via DCR
		if urlmatch.OmitURIInRefusal(uri) {
			return errs.Errorf("public clients registered via DCR cannot use https %s (security restriction)", field.list)
		}
		return errs.Errorf("public clients registered via DCR cannot use https %s (security restriction): %s", field.list, uri)
	}

	// For confidential clients, allow HTTPS or loopback http.
	if parsed.Scheme == "https" || parsed.Scheme == "http" {
		return nil
	}

	// Custom schemes are for public clients only, which is what this branch not accepting
	// them means. The message used to offer "custom scheme" here, which was never true.
	if urlmatch.OmitURIInRefusal(uri) {
		return errs.Errorf("confidential clients must use an https %s, or http on a loopback host", field.entry)
	}
	return errs.Errorf("confidential clients must use an https %s, or http on a loopback host: %s", field.entry, uri)
}

// generateDCRClientIdentifier generates unique client identifier (RFC 7591 §3.2.1)
//
// The dcr_ prefix is cosmetic: it is useful to a human reading a client list or a log line, and
// nothing may depend on it. An administrator can name a client dcr_anything through the admin
// console, so testing the prefix answers "was this named like a self-registered client", not
// "did this client register itself". The clients.created_via_dcr column answers the second, and
// it is what every such test reads (#108).
//
// The identifier a client is registered under is fixed from here on: HandleClientUpdatePut
// refuses to rename a client whose created_via_dcr is set. That is not what makes the prefix
// trustworthy, since it never was; it keeps the prefix and the column from drifting apart for
// the human reading them, which is the only thing the prefix is for (#108, decision 16).
func generateDCRClientIdentifier() string {
	return "dcr_" + uuid.New()
}

// registeredTokenEndpointAuthMethod is the token_endpoint_auth_method a registration stores: the
// method a confidential client registered, and the empty string for a public one, the value of a
// client not held to one method, since is_public already says it sends no secret (#708 decision 3).
func registeredTokenEndpointAuthMethod(method string) string {
	if method == "none" {
		return ""
	}
	return method
}

// registeredGrantTypes is the registration answer's grant_types: what the stored client can do, in
// the order the discovery document lists grant types (RFC 7591 section 3.2.1, #708). A client with
// the authorization code flow is issued a refresh token with every code it redeems, so it lists
// refresh_token beside authorization_code whatever the request named; the client credentials grant
// issues none, so a client with only that grant does not.
func registeredGrantTypes(client *record.Client) []string {
	enabled := map[string]bool{
		oidc.GrantTypeAuthorizationCode.String(): client.AuthorizationCodeEnabled,
		oidc.GrantTypeRefreshToken.String():      client.AuthorizationCodeEnabled,
		oidc.GrantTypeClientCredentials.String(): client.ClientCredentialsEnabled,
	}
	grantTypes := []string{}
	for _, grantType := range oidc.GrantTypesSupported() {
		if enabled[grantType] {
			grantTypes = append(grantTypes, grantType)
		}
	}
	return grantTypes
}

// registeredResponseTypes is the registration answer's response_types, always present: code for a
// client with the authorization code flow, the only response type a self-registered client can use
// since its implicit flow is off, and none for one without it (RFC 7591 section 2.1, #708 decision
// 6). The request's response_types is not read, so a registrant that asked for another value reads
// the replacement here.
func registeredResponseTypes(client *record.Client) []string {
	if client.AuthorizationCodeEnabled {
		return []string{"code"}
	}
	return []string{}
}

// containsGrantType checks if grant type is in the list
func containsGrantType(grantTypes []string, want oidc.GrantType) bool {
	for _, gt := range grantTypes {
		if gt == want.String() {
			return true
		}
	}
	return false
}

// refuseDCR answers a registration the endpoint turns down, a 400 of RFC 7591 section 3.2.2 or the
// 403 of a server taking none, and records it at Warn, the level the logging convention gives a
// refused request. The request log's status was all the server recorded until the demo's
// registrations were checked against the docs: a registrant refused for a redirect URI or a grant
// type learned why from the answer, and its operator had nothing to read. The record carries the
// error code and the description the registrant was answered with, escaped and bounded, since it
// interpolates request text. No audit event: nothing was created, and the request names no client
// of this server to record it against.
func refuseDCR(w http.ResponseWriter, r *http.Request, errorCode, description string, statusCode int) {
	slog.WarnContext(r.Context(), "client registration refused",
		"error_code", errorCode,
		"reason", logging.FieldForLog(description))
	writeDCRError(w, r, errorCode, description, statusCode)
}

// writeDCRError writes RFC 7591 §3.2.2 error response.
//
// The description goes through the conformer the authorization and token endpoints use. RFC 7591
// section 3.2.2 makes error_description "human-readable ASCII text", and descriptions here
// interpolate request text -- a grant type, a redirect URI -- so without it a registrant's quote,
// backslash or non-ASCII character comes back raw, at whatever length it was sent (#428).
//
// The status is committed before the body is encoded, so a failed write has nothing left to
// answer, and it is recorded at Debug, as writeDCRResponse records its own.
func writeDCRError(w http.ResponseWriter, r *http.Request, errorCode, description string, statusCode int) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.WriteHeader(statusCode)

	errorResp := oidc.DynamicClientRegistrationError{
		Error:            errorCode,
		ErrorDescription: oauth.ConformErrorDescription(description),
	}
	if err := json.NewEncoder(w).Encode(errorResp); err != nil {
		slog.DebugContext(r.Context(), "unable to write the registration error response", "error", err)
	}
}

// writeDCRResponse writes RFC 7591 section 3.2.1's 201 with the registered metadata.
//
// The body is encoded before anything is written, so an encoding failure can still be answered in
// section 3.2.2's envelope with a 500 rather than after a committed 201, where it could only have
// been logged. Once the 201 is out a failed write has nothing left to answer, so it is recorded at
// Debug, as the health check records its own (#435).
func writeDCRResponse(w http.ResponseWriter, r *http.Request, response any) {
	body, err := json.Marshal(response)
	if err != nil {
		apiresponse.LogInternalServerError(r, errs.Wrap(err, "unable to encode the registration response"))
		writeDCRError(w, r, "server_error", "Internal server error", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.WriteHeader(http.StatusCreated)
	if _, err := w.Write(append(body, '\n')); err != nil {
		slog.DebugContext(r.Context(), "unable to write the registration response", "error", err)
	}
}
