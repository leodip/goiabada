package issuance

import (
	"context"
	"crypto/rsa"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"slices"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/leodip/goiabada/authserver/internal/oidc"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/signinmethods"
	"github.com/leodip/goiabada/authserver/internal/userclaims"
	"github.com/leodip/goiabada/authserver/internal/uuid"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/errs"
)

// tokenGenerationInput contains all data needed to generate access/id tokens
// regardless of the OAuth flow being used (auth code, implicit, ROPC).
type tokenGenerationInput struct {
	// User and Client (always required)
	User   *record.User
	Client *record.Client
	Roles  []userclaims.Role

	// Scope
	Scope string

	// Authentication context
	ACRLevel        record.ACRLevel // e.g., record.ACRLevel1, record.ACRLevel2Optional
	AuthMethods     []string        // e.g., ["pwd"], ["pwd", "otp", "mfa"]
	AuthenticatedAt time.Time

	// Optional claims
	SessionIdentifier string // Empty means don't include "sid" claim
	// Nonce is the authorization request's nonce, written to the ID token of a sign-in and to no
	// other token: not to any access token, which nothing reads it from, and not to a refreshed ID
	// token, which OpenID Connect Core 1.0 section 12.2 says SHOULD NOT have one (#710 decision 6).
	// Empty means the ID token has none.
	Nonce       string
	AccessToken string // For id_token: if non-empty, include "at_hash" claim (implicit flow)

	// AuthStateGeneration is the generation of the credential that authorized THIS
	// issuance, never the user's current value. Callers set it explicitly, because the
	// correct source differs per flow and reading the convenient one is the bug decision
	// 13 of #106 exists to prevent.
	AuthStateGeneration int64
	// GrantID is the grant_id claim of the access token: the identifier the grant's refresh token
	// family shares, its first refresh token's jti (#676 decision 1). Empty for a flow that issues
	// no refresh token, the implicit flow, whose access token names no grant.
	GrantID string
	// DPoPThumbprint is the RFC 7638 thumbprint of the key the request's DPoP proof was signed with,
	// written to the access token as cnf.jkt (RFC 9449 section 6.1). Empty for a bearer token, and
	// so for every implicit-flow token, which no proof accompanies.
	DPoPThumbprint string
	// GrantIsOffline suppresses the sid claim on ACCESS tokens only. An offline grant
	// outlives the browser session by design, so binding its access tokens to a session
	// identifier the middleware will later fail to resolve breaks exactly the use case
	// offline_access exists for (#106 decision 9). ID tokens keep sid regardless, because
	// RP-initiated logout matches on it.
	GrantIsOffline bool
}

// generateAccessToken builds an access token for the authorization code flow.
//
// parentRefreshToken is nil on the initial code exchange and set when refreshing. It
// decides both the generation and whether the grant is offline, and it has to: on a
// refresh the code is the wrong source for either. Its generation can lag the token's
// (the token may have been promoted while the code was not), and its scope can differ
// from the request's, since a caller may down-scope offline_access away without the
// grant ceasing to be offline (#106 decisions 9 and 13).
//
// tx is the transaction the grant runs in, nil for one that runs in none, as generateAccessTokenCore
// states. A refresh hands over the one its rotation runs in (#132, #437).
//
// grantID is the grant's identifier, which the caller fixes before the access token is minted: on
// the code exchange the jti the first refresh token is about to take, on a refresh the parent's
// FirstRefreshTokenJTI (#676 decision 1).
//
// dpopThumbprint binds the access token to the request's proof key, empty for a bearer token.
func (t *TokenIssuer) generateAccessToken(ctx context.Context, tx *sql.Tx, settings *record.Settings, code *record.Code, roles []userclaims.Role, scope string,
	now time.Time, signingKey *rsa.PrivateKey, keyIdentifier string,
	parentRefreshToken *record.RefreshToken, grantID string, dpopThumbprint string) (string, error) {

	input := t.createTokenInputFromCode(code)
	input.Roles = roles
	input.Scope = scope // Use the provided scope (may differ from code.Scope for refresh)
	input.GrantID = grantID
	input.DPoPThumbprint = dpopThumbprint

	if parentRefreshToken == nil {
		input.AuthStateGeneration = code.AuthStateGeneration
		input.GrantIsOffline = grantIsOffline(code.Scope, code.SessionIdentifier)
	} else {
		input.AuthStateGeneration = parentRefreshToken.AuthStateGeneration
		input.GrantIsOffline = parentRefreshToken.RefreshTokenType == TokenTypeOffline.String()
	}

	return t.generateAccessTokenCore(ctx, tx, settings, input, now, signingKey, keyIdentifier)
}

// generateIDToken builds an ID token for the authorization code flow. parentRefreshToken is nil on
// the code exchange, the sign-in, whose ID token carries the code's nonce, and set when refreshing,
// whose ID token has none (OpenID Connect Core 1.0 section 12.2, #710 decision 6).
func (t *TokenIssuer) generateIDToken(ctx context.Context, tx *sql.Tx, settings *record.Settings, code *record.Code, roles []userclaims.Role, scope string,
	now time.Time, signingKey *rsa.PrivateKey, keyIdentifier string, parentRefreshToken *record.RefreshToken) (string, error) {

	input := t.createTokenInputFromCode(code)
	input.Roles = roles
	input.Scope = scope // Use the provided scope (may differ from code.Scope for refresh)
	if parentRefreshToken != nil {
		input.Nonce = ""
	}
	return t.generateIDTokenCore(ctx, tx, settings, input, now, signingKey, keyIdentifier)
}

// claimMapper builds the user-claims mapper for one token type. The fields after the port are
// issuance's side of the two divergences userclaims keeps as inputs rather than merging: the base
// URLs are the ones injected into this issuer, and the include flag is the token type's own (#387
// decision 5). updated_at was a third until it turned out to be a defect: issuance wrote it for
// any scope but a lone openid, and in an access token for a lone openid too, because the audience
// loop used to append a scope to the slice the claim block read. It now rides with the profile
// scope, as it does at /userinfo and as this repository's own documentation has always said.
func (t *TokenIssuer) claimMapper(inclusion userclaims.Inclusion) userclaims.Mapper {
	return userclaims.Mapper{
		Database:            t.database,
		BaseURL:             t.baseURL,
		AdminConsoleBaseURL: t.adminConsoleBaseURL,
		Inclusion:           inclusion,
	}
}

// tokenLifetimeSeconds is how long an access or ID token lives: the client's own lifetime when it
// sets one, else the server's. A client's 0 means it inherits the setting. Every grant reads it
// here; client credentials once kept its own copy of the lifetime and read the setting alone,
// ignoring an override every other grant honoured (#437).
func tokenLifetimeSeconds(settings *record.Settings, client *record.Client) int {
	if client.TokenExpirationInSeconds > 0 {
		return client.TokenExpirationInSeconds
	}
	return settings.TokenExpirationInSeconds
}

// generateAccessTokenCore creates an access token using the unified tokenGenerationInput.
// This is the single implementation used by the flows that issue for a user (auth code, implicit,
// ROPC); it decides the claims of the sign-in and hands them to finishAccessToken, as the client
// credentials grant does its own.
//
// tx is the transaction the issuance runs in, nil when it runs in none, and it reaches the one read
// the builder makes, the claim mapper's picture lookup. A caller that holds a transaction hands it
// over, because on sqlitedb's single connection a read on nil waits for the connection that
// transaction holds until the context expires, and the picture claim is dropped without an error
// (#437).
func (t *TokenIssuer) generateAccessTokenCore(ctx context.Context, tx *sql.Tx, settings *record.Settings, input *tokenGenerationInput,
	now time.Time, signingKey *rsa.PrivateKey, keyIdentifier string) (string, error) {

	claims := make(jwt.MapClaims)

	// The claims of the user's sign-in. Those every access token carries are finishAccessToken's.
	claims["sub"] = input.User.Subject
	if input.GrantID != "" {
		claims["grant_id"] = input.GrantID
	}
	claims["auth_time"] = input.AuthenticatedAt.Unix()
	claims["acr"] = input.ACRLevel.String()
	// Omit amr rather than signing an empty array. OIDC Core 1.0 section 2 makes amr OPTIONAL, so
	// absent says nothing about how the user authenticated, where "amr": [] positively asserts that
	// no method was used. Reinstating the unconditional assignment would sign that false claim for
	// any grant whose session carries an empty auth_methods, which the column permits (#240).
	if len(input.AuthMethods) > 0 {
		claims["amr"] = input.AuthMethods
	}
	claims["auth_state_generation"] = input.AuthStateGeneration

	// Optional sid claim, suppressed for offline grants: see GrantIsOffline.
	if len(input.SessionIdentifier) > 0 && !input.GrantIsOffline {
		claims["sid"] = input.SessionIdentifier
	}

	scopes := strings.Split(input.Scope, " ")

	// Build audience collection from scopes
	audCollection := []string{}
	for _, s := range scopes {
		if oidc.IsClaimScope(s) || oidc.IsOfflineAccessScope(s) {
			// A claim scope is answered at /userinfo, which the authserver resource serves, so it
			// names authserver as an audience. A groups-only grant, which carries no openid and
			// may carry no resource scope, would otherwise have no audience at all.
			//
			// offline_access names it too: the auth server is the one resource it means anything
			// to, since it is what lets the refresh token outlive the session, and RFC 9068 section
			// 2.2.3 says every scope in the token MUST mean something to a resource in aud (#676
			// decision 3).
			if !slices.Contains(audCollection, builtin.AuthServerResourceIdentifier) {
				audCollection = append(audCollection, builtin.AuthServerResourceIdentifier)
			}
			continue
		}
		parts := strings.Split(s, ":")
		if len(parts) != 2 {
			return "", errs.Errorf("invalid scope: %v", s)
		}
		if !slices.Contains(audCollection, parts[0]) {
			audCollection = append(audCollection, parts[0])
		}
	}
	switch {
	case len(audCollection) == 0:
		return "", errs.Errorf("unable to generate an access token without an audience. scope: '%v'", input.Scope)
	case len(audCollection) == 1:
		claims["aud"] = audCollection[0]
	case len(audCollection) > 1:
		claims["aud"] = audCollection
	}

	// No nonce: it belongs to the ID token of a sign-in alone (see tokenGenerationInput.Nonce).

	// OpenID Connect claims in access token (if enabled)
	includeOpenIDConnectClaimsInAccessToken := settings.IncludeOpenIDConnectClaimsInAccessToken
	if input.Client.IncludeOpenIDConnectClaimsInAccessToken == record.ThreeStateSettingOn.String() ||
		input.Client.IncludeOpenIDConnectClaimsInAccessToken == record.ThreeStateSettingOff.String() {
		includeOpenIDConnectClaimsInAccessToken = input.Client.IncludeOpenIDConnectClaimsInAccessToken == record.ThreeStateSettingOn.String()
	}

	mapper := t.claimMapper(userclaims.InclusionAccessToken)

	if slices.Contains(scopes, "openid") && includeOpenIDConnectClaimsInAccessToken {
		mapper.AddOpenIDConnectClaims(ctx, tx, claims, input.User, scopes)
	}

	// groups, attributes and roles (using the IncludeInAccessToken filter), outside the OIDC claim
	// settings above: a client that turned the OIDC claims off still receives these.
	mapper.AddGroupClaims(claims, input.User, scopes)
	mapper.AddAttributeClaims(claims, input.User, scopes)
	mapper.AddRoleClaims(claims, input.Roles, input.Client.ID, scopes)

	return finishAccessToken(claims, settings, input.Client, input.Scope, input.DPoPThumbprint, now, signingKey, keyIdentifier)
}

// finishAccessToken is the one step that ends every access token, whatever its grant: it writes the
// claims every access token carries, sets the header and signs the token. claims holds what the
// grant decides, its subject, its audience and, for a user's grant, the claims of the sign-in, and
// none of the claims written here, so a claim every access token must carry is written once, for
// every grant, the client credentials grant's included.
//
// client_id is REQUIRED by RFC 9068 section 2.2, though a client credentials token's sub names the
// client too. The auth server's own access-token check reads the client from it and refuses the
// token once that client is disabled or gone (#676 decision 6). client_internal_id is the internal
// id of the client's row, reserved for that check: a rename can give the identifier client_id names
// to another client, and the check refuses the token once the client holding it is not this row
// (#710 decision 9). The typ claim is TokenTypeBearer on
// every access token, and the header's typ is AccessTokenHeaderType (RFC 9068 section 2.1).
//
// A token issued for a request with a valid DPoP proof is bound to the proof's key: dpopThumbprint
// is the key's RFC 7638 thumbprint, written as cnf.jkt (RFC 9449 section 6.1), and empty for a
// bearer token. The typ claim stays TokenTypeBearer on a bound token: it is the access-token label,
// not how the token is presented, and cnf.jkt alone says the token is bound (#42 decision 3).
//
// A token carrying any of the eleven authserver: scopes added in this release also carries the
// reserved authserver_permissions_generation marker (with no database read), while tokens carrying
// none of them keep their exact form (#1126 decision 15).
func finishAccessToken(claims jwt.MapClaims, settings *record.Settings, client *record.Client, scope string,
	dpopThumbprint string, now time.Time, signingKey *rsa.PrivateKey, keyIdentifier string) (string, error) {

	claims["iss"] = settings.Issuer
	claims["client_id"] = client.ClientIdentifier
	claims["client_internal_id"] = client.ID
	claims["iat"] = now.Unix()
	claims["nbf"] = now.Unix()
	claims["jti"] = uuid.New()
	claims["typ"] = TokenTypeBearer.String()
	claims["exp"] = now.Add(time.Second * time.Duration(tokenLifetimeSeconds(settings, client))).Unix()
	claims["scope"] = scope
	if len(AuthServerPermissionsGenerationIdentifiers(scope)) > 0 {
		claims[AuthServerPermissionsGenerationClaim] = AuthServerPermissionsGeneration
	}
	if dpopThumbprint != "" {
		claims["cnf"] = map[string]string{"jkt": dpopThumbprint}
	}

	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	token.Header["kid"] = keyIdentifier
	token.Header["typ"] = AccessTokenHeaderType
	accessToken, err := token.SignedString(signingKey)
	if err != nil {
		return "", errs.Wrap(err, "unable to sign access_token")
	}
	return accessToken, nil
}

// generateIDTokenCore creates an id_token using the unified tokenGenerationInput.
// This is the single implementation used by all OAuth flows (auth code, implicit, ROPC). tx is
// generateAccessTokenCore's.
func (t *TokenIssuer) generateIDTokenCore(ctx context.Context, tx *sql.Tx, settings *record.Settings, input *tokenGenerationInput,
	now time.Time, signingKey *rsa.PrivateKey, keyIdentifier string) (string, error) {

	claims := make(jwt.MapClaims)

	// Standard claims (same for all flows)
	claims["iss"] = settings.Issuer
	claims["sub"] = input.User.Subject
	claims["iat"] = now.Unix()
	claims["nbf"] = now.Unix()
	claims["auth_time"] = input.AuthenticatedAt.Unix()
	claims["jti"] = uuid.New()
	claims["acr"] = input.ACRLevel.String()
	// Omitted when no method was recorded, for the reason given in generateAccessTokenCore (#240).
	if len(input.AuthMethods) > 0 {
		claims["amr"] = input.AuthMethods
	}

	// Optional sid claim
	if len(input.SessionIdentifier) > 0 {
		claims["sid"] = input.SessionIdentifier
	}

	scopes := strings.Split(input.Scope, " ")

	// ID token audience is always the client identifier
	claims["aud"] = input.Client.ClientIdentifier

	tokenExpirationInSeconds := tokenLifetimeSeconds(settings, input.Client)

	claims["exp"] = now.Add(time.Second * time.Duration(tokenExpirationInSeconds)).Unix()

	// The sign-in's nonce, which a caller leaves empty for a refreshed ID token.
	if len(input.Nonce) > 0 {
		claims["nonce"] = input.Nonce
	}

	// Optional at_hash claim (for implicit flow when id_token is issued alongside access_token)
	// Per OIDC Core 3.2.2.10
	if len(input.AccessToken) > 0 {
		claims["at_hash"] = t.calculateAtHash(input.AccessToken)
	}

	// OpenID Connect claims in ID token (if enabled)
	// Per OIDC Core 5.4, scope claims (email, profile, etc.) MAY be in ID tokens
	// but SHOULD be available from /userinfo endpoint for strict conformance.
	includeOpenIDConnectClaimsInIDToken := settings.IncludeOpenIDConnectClaimsInIDToken
	if input.Client.IncludeOpenIDConnectClaimsInIDToken == record.ThreeStateSettingOn.String() ||
		input.Client.IncludeOpenIDConnectClaimsInIDToken == record.ThreeStateSettingOff.String() {
		includeOpenIDConnectClaimsInIDToken = input.Client.IncludeOpenIDConnectClaimsInIDToken == record.ThreeStateSettingOn.String()
	}

	mapper := t.claimMapper(userclaims.InclusionIDToken)

	if includeOpenIDConnectClaimsInIDToken {
		mapper.AddOpenIDConnectClaims(ctx, tx, claims, input.User, scopes)
	}

	// groups, attributes and roles (using the IncludeInIDToken filter), outside the OIDC claim
	// setting above, as they are in the access token.
	mapper.AddGroupClaims(claims, input.User, scopes)
	mapper.AddAttributeClaims(claims, input.User, scopes)
	mapper.AddRoleClaims(claims, input.Roles, input.Client.ID, scopes)

	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	token.Header["kid"] = keyIdentifier
	idToken, err := token.SignedString(signingKey)
	if err != nil {
		return "", errs.Wrap(err, "unable to sign id_token")
	}
	return idToken, nil
}

// createTokenInputFromCode creates a tokenGenerationInput from an authorization code.
// Used by the authorization code flow and its refreshes. Splits the saved code.AuthMethods
// verbatim with no projection so pre-upgrade and upgraded grants preserve the AMR list fixed at
// code issuance (#1109 decisions 1 and 4).
func (t *TokenIssuer) createTokenInputFromCode(code *record.Code) *tokenGenerationInput {
	return &tokenGenerationInput{
		User:              &code.User,
		Client:            &code.Client,
		Scope:             code.Scope,
		ACRLevel:          code.ACRLevel,
		AuthMethods:       authMethodsToArray(code.AuthMethods),
		AuthenticatedAt:   code.AuthenticatedAt,
		SessionIdentifier: code.SessionIdentifier,
		Nonce:             code.Nonce,
	}
}

// createTokenInputFromImplicit creates a tokenGenerationInput from an ImplicitGrantInput.
// Used by the implicit flow (deprecated in OAuth 2.1). Projects the ceremony's proved methods
// directly through the sign-in method registry (#1109 decision 4).
func (t *TokenIssuer) createTokenInputFromImplicit(input *ImplicitGrantInput) *tokenGenerationInput {
	return &tokenGenerationInput{
		User:              input.User,
		Client:            input.Client,
		Scope:             input.Scope,
		ACRLevel:          input.ACRLevel,
		AuthMethods:       t.registryOrDefault().ProjectAMR(input.AuthMethods),
		AuthenticatedAt:   input.AuthenticatedAt,
		SessionIdentifier: input.SessionIdentifier,
		Nonce:             input.Nonce,

		AuthStateGeneration: input.AuthStateGeneration,
		// Implicit is always session-bound: there is no refresh token, so nothing outlives
		// the session and sid stays on the access token.
		GrantIsOffline: false,
	}
}

// createTokenInputFromROPC creates a tokenGenerationInput from an ROPCGrantInput.
// Used by the ROPC flow (deprecated in OAuth 2.1).
// ROPC always uses password-only authentication projected through the sign-in method registry
// (ACR: urn:goiabada:level1, AMR: ["pwd"] under the default registry, #1109 decision 4).
//
// Level 1 because that is what password-only means in discovery's acr_values_supported and on the
// docs site's ACR page. Until #433 this wrote urn:goiabada:pwd, a value outside both that nothing
// reads back; OIDC Core 1.0 section 2 leaves acr values to the parties, so the published list is
// the contract, and a value outside it tells a client nothing it can check.
func (t *TokenIssuer) createTokenInputFromROPC(input *ROPCGrantInput) *tokenGenerationInput {
	return &tokenGenerationInput{
		User:              input.User,
		Client:            input.Client,
		Scope:             input.Scope,
		ACRLevel:          record.ACRLevel1,
		AuthMethods:       t.registryOrDefault().ProjectAMR(signinmethods.IDPassword),
		AuthenticatedAt:   input.AuthenticatedAt,
		SessionIdentifier: "", // ROPC is sessionless: see ROPCGrantInput
		Nonce:             "", // ROPC doesn't use nonce
		DPoPThumbprint:    input.DPoPThumbprint,
	}
}

// calculateAtHash computes the at_hash claim per OIDC Core 3.2.2.10
// at_hash = base64url(left_half(SHA256(access_token)))
func (t *TokenIssuer) calculateAtHash(accessToken string) string {
	hash := sha256.Sum256([]byte(accessToken))
	leftHalf := hash[:len(hash)/2] // Left-most half (16 bytes for SHA256)
	return base64.RawURLEncoding.EncodeToString(leftHalf)
}

// generateROPCAccessToken creates an access token for ROPC flow.
// generateROPCAccessToken builds an access token for the ROPC flow.
//
// parentRefreshToken is nil on the initial password grant, where the generation comes from
// the User snapshot the password validation returned, and set when refreshing, where it
// comes from the parent token. The distinction matters because the refresh path reloads
// the user: reading that reloaded user would stamp a grant authenticated under an older
// generation with the current one, laundering it forward (#106 decision 13).
//
// ROPC grants are always offline, so no access token here ever carries sid. grantID is
// generateAccessToken's.
func (t *TokenIssuer) generateROPCAccessToken(ctx context.Context, tx *sql.Tx, settings *record.Settings, input *ROPCGrantInput, roles []userclaims.Role, scope string,
	now time.Time, signingKey *rsa.PrivateKey, keyIdentifier string,
	parentRefreshToken *record.RefreshToken, grantID string) (string, error) {

	tokenInput := t.createTokenInputFromROPC(input)
	tokenInput.Roles = roles
	tokenInput.Scope = scope // Use the provided scope
	tokenInput.GrantID = grantID
	tokenInput.GrantIsOffline = true

	if parentRefreshToken == nil {
		tokenInput.AuthStateGeneration = input.User.AuthStateGeneration
	} else {
		tokenInput.AuthStateGeneration = parentRefreshToken.AuthStateGeneration
	}

	return t.generateAccessTokenCore(ctx, tx, settings, tokenInput, now, signingKey, keyIdentifier)
}

// generateROPCIDToken creates an id_token for ROPC flow.
func (t *TokenIssuer) generateROPCIDToken(ctx context.Context, tx *sql.Tx, settings *record.Settings, input *ROPCGrantInput, roles []userclaims.Role, scope string,
	now time.Time, signingKey *rsa.PrivateKey, keyIdentifier string) (string, error) {

	tokenInput := t.createTokenInputFromROPC(input)
	tokenInput.Roles = roles
	tokenInput.Scope = scope // Use the provided scope
	return t.generateIDTokenCore(ctx, tx, settings, tokenInput, now, signingKey, keyIdentifier)
}

// authMethodsToArray converts a space-separated auth methods string to a JSON array
// as required by OIDC Core 1.0 Section 2. The amr claim MUST be a JSON array of strings.
//
// Examples:
//   - "pwd" -> ["pwd"]
//   - "pwd otp" -> ["pwd", "otp"]
//   - "" -> []
func authMethodsToArray(authMethods string) []string {
	if authMethods == "" {
		return []string{}
	}
	return strings.Fields(authMethods)
}
