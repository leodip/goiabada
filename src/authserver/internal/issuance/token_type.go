package issuance

import (
	"slices"
	"strings"

	"github.com/leodip/goiabada/authserver/internal/oidc"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/oauth"
)

// TokenType names the typ of a token TokenIssuer produces: the ID token, the access token, and the
// two kinds of refresh token. The two refresh values are also what refresh_tokens.refresh_token_type
// stores, so the branch that chooses the type and every branch that later reads it spell it from
// here rather than from a literal (#433). It is here because TokenIssuer produces every value it
// has, and out of core because the admin console issues nothing (#385).
type TokenType int

const (
	TokenTypeID TokenType = iota
	TokenTypeBearer
	// TokenTypeRefresh is a session-bound refresh token, valid while its browser session is.
	TokenTypeRefresh
	// TokenTypeOffline is an offline_access refresh token, which outlives the session.
	TokenTypeOffline
)

// String returns the label, or "" for a TokenType outside the declared range, rather than
// panicking on the slice index. Not reachable from any int conversion today -- every production
// value is one of the four constants -- but the guard goes on the type so the next caller cannot
// step on it (#385).
func (tt TokenType) String() string {
	if tt < TokenTypeID || tt > TokenTypeOffline {
		return ""
	}
	return []string{"ID", "Bearer", "Refresh", "Offline"}[tt]
}

// IsNotIDTokenTyp reports whether typ is the typ claim of a token this server issues that is not an
// ID Token: an access token's Bearer, or a refresh token's Refresh or Offline. The ID Token carries
// no typ at all, and neither does the short-lived hint the account logout mints, so an
// id_token_hint carrying one of these is no ID Token, which /auth/authorize and logout both refuse
// (#401). It is a denylist rather than a requirement that typ be "ID" for exactly that reason:
// requiring it would refuse every real hint.
func IsNotIDTokenTyp(typ string) bool {
	switch typ {
	case TokenTypeBearer.String(), TokenTypeRefresh.String(), TokenTypeOffline.String():
		return true
	}
	return false
}

// AccessTokenHeaderType is the JOSE header typ every access token carries, from every grant (RFC
// 9068 section 2.1 MUST). The auth server's own access-token check requires it, as section 4 asks of
// every resource server, so an ID or refresh token, which keep the library's default header, and an
// access token issued before #676, whose header said JWT, are never taken for one. The typ CLAIM
// stays TokenTypeBearer, since APIs may read it.
const AccessTokenHeaderType = "at+jwt"

// IDTokenHeaderType is the JOSE header typ every ID Token carries: golang-jwt's default, which the
// ID Token and the account logout's hint keep. RFC 7519 section 5.1 recommends it for a JWT.
const IDTokenHeaderType = "JWT"

// HasIDTokenHeader reports whether a JOSE header is an ID Token's: its typ is JWT, compared as a
// media type, without regard to case and with the application/ prefix optional (RFC 7515 section
// 4.1.9). /auth/authorize and logout require it of an id_token_hint, beside IsNotIDTokenTyp's check
// of the claim, because the claim cannot tell every token apart: a logout token carries no typ
// claim, is signed with the same key and names sub, sid and aud, the cross-JWT confusion
// Back-Channel Logout 1.0 section 4.1 and RFC 8725 section 3.11 describe. A requirement rather than
// a list of what is refused, so a token type added later is refused without joining one (#784
// decision 12). A refresh token keeps the default header too, which is why the claim check stays.
func HasIDTokenHeader(header map[string]interface{}) bool {
	typ, _ := header["typ"].(string)
	return strings.EqualFold(typ, IDTokenHeaderType) || strings.EqualFold(typ, "application/"+IDTokenHeaderType)
}

// ResponseTokenType is the token_type a token response, or an introspection of the access token,
// answers: DPoP for an access token bound to a proof key, whose thumbprint dpopThumbprint is (RFC
// 9449 sections 5 and 6.2 MUST), and Bearer otherwise.
func ResponseTokenType(dpopThumbprint string) string {
	if dpopThumbprint != "" {
		return "DPoP"
	}
	return TokenTypeBearer.String()
}

// AccessTokenThumbprint reads the proof key's thumbprint an access token is bound to, its cnf.jkt
// as finishAccessToken writes it (RFC 9449 section 6.1), or "" for a bearer token: one with no cnf,
// or whose cnf holds no jkt string. The token is one the auth server signed, so its cnf is always
// the object finishAccessToken wrote, when it has one.
func AccessTokenThumbprint(token oauth.JWTToken) string {
	cnf, _ := token.Claims["cnf"].(map[string]interface{})
	jkt, _ := cnf["jkt"].(string)
	return jkt
}

const (
	// AuthServerPermissionsGenerationClaim is the reserved private claim stamped on an access token
	// carrying one of the authserver: permission scopes added in this release (#1126 decision 15).
	// It records the generation of built-in authserver permission names the issuing server knew, so
	// liveness.AccessToken can distinguish a token signed after the upgrade from one signed by an
	// older auth server whose clock ran ahead of the database's.
	AuthServerPermissionsGenerationClaim = "authserver_permissions_generation"

	// AuthServerPermissionsGeneration is the generation of built-in authserver permission names
	// known to this server. A later release that adds built-in authserver permissions and renames
	// colliding operator permissions raises it.
	AuthServerPermissionsGeneration int64 = 1
)

var generation1AuthServerPermissionIdentifiers = []string{
	builtin.ReadUsersPermissionIdentifier,
	builtin.ReadClientsPermissionIdentifier,
	builtin.ReadSettingsPermissionIdentifier,
	builtin.ReadAuditLogPermissionIdentifier,
	builtin.SupportUsersPermissionIdentifier,
	builtin.GrantPermissionsPermissionIdentifier,
	builtin.ManageBrandingPermissionIdentifier,
	builtin.ManageLegalDocumentsPermissionIdentifier,
	builtin.ManageResourcesPermissionIdentifier,
	builtin.ManageKeysPermissionIdentifier,
	builtin.ManageRolesPermissionIdentifier,
}

// AuthServerPermissionsGenerationIdentifiers returns the distinct bare permission identifiers among
// the eleven authserver permissions added in generation 1 that appear as authserver:<identifier> in
// scope, in the order scope names them, or nil when none appear. Both finishAccessToken and
// liveness.AccessToken read this single definition so issuance stamps the marker on the exact set
// of scopes the liveness check consults permission_renames for (#1126 decision 15).
func AuthServerPermissionsGenerationIdentifiers(scope string) []string {
	const prefix = builtin.AuthServerResourceIdentifier + ":"
	var (
		matched []string
		seen    map[string]struct{}
	)
	for _, entry := range oidc.SplitScope(scope) {
		ident, ok := strings.CutPrefix(entry, prefix)
		if !ok || !slices.Contains(generation1AuthServerPermissionIdentifiers, ident) {
			continue
		}
		if seen == nil {
			seen = make(map[string]struct{})
		}
		if _, dup := seen[ident]; dup {
			continue
		}
		seen[ident] = struct{}{}
		matched = append(matched, ident)
	}
	return matched
}
