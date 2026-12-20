// Package liveness decides whether a token the auth server issued is still live: whether the
// client, the user, the session, the authentication generation, the grant and the issuing flow
// still hold, and, for an access token, whether it is one at all under RFC 9068, whether its jti
// was revoked when it carries no grant, and whether every permission scope it carries (plus, for
// an administrative user token, the client's allowance) still holds. It reads the stored state and
// returns a verdict; what to answer and what to log are the caller's. The bearer guard in front of
// /userinfo, the admin and account APIs and the browser session API calls AccessToken, write
// transactions that re-evaluate live authority under lock call AccessTokenTx on their transaction,
// the refresh grant calls RefreshToken, and revocation and introspection call the same checks, so
// they can never disagree about a token (#676 decisions 1 and 7, #944 decisions 1 to 3, #968
// decisions 1 to 6, #969 decisions 1 to 6, #1170 decision 3).
package liveness

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/leodip/goiabada/authserver/internal/issuance"
	"github.com/leodip/goiabada/authserver/internal/oidc"
	"github.com/leodip/goiabada/authserver/internal/permissions"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/oauth"
)

// ErrNoSettings is the fault of a caller that passed no settings where a check needs them: an
// access token's issuer cannot be compared without them, nor a session's idle and max-lifetime
// bounds measured, and skipping either would let a token the settings refuse ride a still-valid
// JWT.
var ErrNoSettings = errors.New("no settings to check the token against")

// Refusal names why a token is not live, or Live when it is.
type Refusal int

const (
	// The zero Refusal comes with a fault: the check could not decide, so the zero Verdict is
	// never live.
	_ Refusal = iota
	Live
	// BlankSubject is a user's token whose sub is empty or whitespace.
	BlankSubject
	// UserNotFound is a token whose subject no longer resolves to a user.
	UserNotFound
	// UserDisabled is a token of a disabled user (#106 decision 6).
	UserDisabled
	// TokenGenerationSuperseded is a token without sid whose own generation claim is behind, ahead
	// of or not a reading of its user's generation.
	TokenGenerationSuperseded
	// SessionNotFound is a token whose sid names a session that no longer exists.
	SessionNotFound
	// SessionOfAnotherUser is a token whose sid names a session of another user (#133).
	SessionOfAnotherUser
	// SessionExpired is a token whose session is past its idle timeout or its maximum lifetime.
	SessionExpired
	// SessionGenerationSuperseded is a token whose session is on a generation its user has left.
	SessionGenerationSuperseded
	// NotAnAccessTokenHeader is a token whose JOSE header typ is not at+jwt: an access token issued
	// before #676, or a token of another kind (RFC 9068 section 4).
	NotAnAccessTokenHeader
	// ForeignIssuer is a token whose iss is not exactly the configured issuer.
	ForeignIssuer
	// ClientNotFound is a token whose client_id names no client, or that carries none, or names a
	// client created after the token was issued: the client it was issued to was deleted, and a new
	// one took its identifier (#676 decision 6). It is also a token whose client_internal_id is not
	// the row of the client its client_id names, or is not a whole number: the client it was issued
	// to was renamed, and another took its identifier (#710 decision 9).
	ClientNotFound
	// ClientDisabled is a token whose client is disabled (#676 decision 6).
	ClientDisabled
	// GrantRevoked is a token whose grant_id names a grant that is no longer live: its refresh
	// token family is recorded as revoked or has no member left that is not (#676 decision 1).
	GrantRevoked
	// AccessTokenRevoked is a token without grant_id whose jti is stored as revoked, or that carries
	// no jti, which the auth server never signs (#676 decision 1).
	AccessTokenRevoked
	// PermissionRenamed is an access token carrying a renamed authserver permission scope that lacks
	// the upgraded server's marker claim or whose iat is not after the rename (#1126 decision 15).
	PermissionRenamed
	// FlowDisabled is an access token whose issuing flow is currently turned off for its client
	// (#968 decisions 1 to 4 and 6).
	FlowDisabled
	// AdministrativeScopeNotAllowed is a user's token carrying an administrative scope whose client
	// may no longer request administrative scopes (#944 decision 3).
	AdministrativeScopeNotAllowed
	// PermissionNotHeld is a token carrying a permission scope whose holder no longer holds that
	// permission (#944 decision 1, #969 decisions 1 to 4).
	PermissionNotHeld
)

const (
	// FlowAuthorizationCode names the authorization code flow on a FlowDisabled verdict.
	FlowAuthorizationCode = "authorization_code"
	// FlowClientCredentials names the client credentials flow on a FlowDisabled verdict.
	FlowClientCredentials = "client_credentials"
	// FlowImplicit names the implicit flow on a FlowDisabled verdict.
	FlowImplicit = "implicit"
	// FlowPassword names the password (ROPC) flow on a FlowDisabled verdict.
	FlowPassword = "password"
)

// Database is what the check reads: the token's client, a deletion of its identifier, its user,
// the session its sid names, the grant its grant_id names, for a token without one whether its jti
// is stored as revoked, any recorded rename of a carried generation-1 authserver permission, and
// which permission scopes the user or client holds across all resources.
type Database interface {
	GetClientByClientIdentifier(ctx context.Context, tx *sql.Tx, clientIdentifier string) (*record.Client, error)
	GetDeletedClientByClientIdentifier(ctx context.Context, tx *sql.Tx, clientIdentifier string) (*record.DeletedClient, error)
	GetUserBySubject(ctx context.Context, tx *sql.Tx, subject string) (*record.User, error)
	GetUserSessionBySessionIdentifier(ctx context.Context, tx *sql.Tx, sessionIdentifier string) (*record.UserSession, error)
	GetRefreshTokenFamilyLiveness(ctx context.Context, tx *sql.Tx, firstRefreshTokenJTI string) (record.RefreshTokenFamilyLiveness, error)
	IsAccessTokenRevoked(ctx context.Context, tx *sql.Tx, jti string) (bool, error)
	GetPermissionRenamesByOldIdentifiers(ctx context.Context, tx *sql.Tx, oldIdentifiers []string) ([]record.PermissionRename, error)
	GetUserPermissionScopes(ctx context.Context, tx *sql.Tx, userID int64) ([]string, error)
	GetClientPermissionScopes(ctx context.Context, tx *sql.Tx, clientID int64) ([]string, error)
}

// Verdict is the check's answer, with what it read on the way so a caller can log it: the client,
// once the token's client_id resolved to one; the user, once the subject resolved to one; the
// session identifier, once the check reached the token's session; the session, once it was found;
// Flow, the issuing flow refused by FlowDisabled; and Scope, the scope refused by
// PermissionRenamed, AdministrativeScopeNotAllowed or PermissionNotHeld.
type Verdict struct {
	Refusal                    Refusal
	Client                     *record.Client
	User                       *record.User
	SessionIdentifier          string
	Session                    *record.UserSession
	Flow                       string
	Scope                      string
	UserPermissionScopesLoaded bool
	UserIsAdministrator        bool
}

// Live reports whether the token is live.
func (v Verdict) Live() bool {
	return v.Refusal == Live
}

// Revocable reports whether an explicit revocation at /auth/revoke should be carried out for a
// token with this verdict (#944 decision 10, #968 decision 4, #969 decision 6). A live token is
// revocable, and so is one refused only because its issuing flow is off (alone or together with
// lost permission authority), its holder lacks a permission it carries, or its client's
// administrative scope allowance was switched off: every other check has already passed, so
// turning the flow back on or restoring the authority before expiry would otherwise make the token
// live again.
func (v Verdict) Revocable() bool {
	return v.Refusal == Live ||
		v.Refusal == FlowDisabled ||
		v.Refusal == AdministrativeScopeNotAllowed ||
		v.Refusal == PermissionNotHeld
}

// Subject is the one reading of an access token's subject: trimmed, and false when nothing is left.
// The check looks the user up by it, and reqctx's accessors answer it to the per-subject rate
// limiter and the account handlers, so they cannot name different users for one token. They used
// to read it separately, the first two trimming and the handlers not, which agreed only because the
// auth server mints no subject with surrounding whitespace.
func Subject(token oauth.JWTToken) (string, bool) {
	subject := strings.TrimSpace(token.StringClaim("sub"))
	return subject, subject != ""
}

// IsUserBoundToken reports whether token represents an authenticated user rather than a
// client_credentials grant: true when the server-issued auth_time claim is present. Both
// AccessTokenTx and middleware.RequireUserBoundToken read this single discriminator so user-token
// classification cannot drift across the guard, liveness checks and in-transaction rechecks
// (#104, #1170).
func IsUserBoundToken(token oauth.JWTToken) bool {
	_, hasAuthTime := token.Claims["auth_time"]
	return hasAuthTime
}

// AccessTokenOwnerDatabase is what AccessTokenOwner reads for an older access token that carries
// no client_internal_id claim: the client its client_id names and, when the token was issued in
// that client's creation second, any recorded deletion of that identifier. A current access token
// names its client's row in its own signed claims and reads nothing.
type AccessTokenOwnerDatabase interface {
	GetClientByClientIdentifier(ctx context.Context, tx *sql.Tx, clientIdentifier string) (*record.Client, error)
	GetDeletedClientByClientIdentifier(ctx context.Context, tx *sql.Tx, clientIdentifier string) (*record.DeletedClient, error)
}

// AccessTokenOwner reports the internal id of the client an access token was issued to, without
// reading anything about the token's state (#949 decisions 4 and 9).
//
// A current access token carries client_internal_id in its signed claims: when present and well
// formed (a positive int64, exact beyond float64's 2^53-1 limit), that id is returned with no
// database read; when present and malformed or non-positive, no owner can be established.
//
// An older access token without client_internal_id is matched by the identity-only checks
// AccessToken uses: the client its client_id names, its creation time against the token's iat and,
// for a token issued in that same second, the record of deleted identifiers. The client's enabled
// flag, the user, the session, the grant and permissions are not consulted. When no owner can be
// established, it returns (0, false, nil). Any database error is returned as a fault.
func AccessTokenOwner(ctx context.Context, database AccessTokenOwnerDatabase, token oauth.JWTToken) (int64, bool, error) {
	if !HasAccessTokenHeader(token) {
		return 0, false, nil
	}
	clientRow, namesClientRow, wellFormed := tokenClientRow(token)
	if namesClientRow {
		if !wellFormed || clientRow <= 0 {
			return 0, false, nil
		}
		return clientRow, true, nil
	}

	clientIdentifier := token.StringClaim("client_id")
	if clientIdentifier == "" {
		return 0, false, nil
	}
	client, err := database.GetClientByClientIdentifier(ctx, nil, clientIdentifier)
	if err != nil {
		return 0, false, errs.Wrap(err, "failed to look up client for bearer token ownership")
	}
	if client == nil {
		return 0, false, nil
	}
	issued, err := issuedToClient(ctx, database, nil, token, client)
	if err != nil {
		return 0, false, err
	}
	if !issued {
		return 0, false, nil
	}
	return client.ID, true, nil
}

// AccessToken checks an access token whose signature, audience and expiry the caller has already
// verified, against the state it stands for at now.
//
// First the token itself, as RFC 9068 section 4 asks of every resource server (#676 decisions 2 and
// 4): its JOSE header typ is at+jwt, and its iss is exactly the configured issuer. An access token
// issued before #676 carries the header typ JWT and is refused here, as is every token after the
// issuer setting changes. Neither refusal reads anything.
//
// Then its client (decision 6): the client its client_id names exists, is the one the token was
// issued to, and is enabled, for a client's token as for a user's. A token from a disabled client is
// refused while the client stays disabled, and works again if it is re-enabled before the token
// expires; one from a deleted client never does, a new client taking its identifier included; nor
// does one from a renamed client once another client holds the identifier it names. See
// tokenClientRow and issuedToClient.
//
// Then, once the user, session and generation checks have passed, its grant (#676 decision 1): a
// token carrying grant_id is live only while its grant is, and a token without one only while its
// jti is not stored as revoked. See grantAccessToken and revokedAccessToken.
//
// Next, renamed authserver permissions (#1126 decision 15): a token carrying any of the eleven
// authserver: scopes added in this release reads permission_renames for those names, and is
// refused with PermissionRenamed (non-revocable) when a carried name was renamed and the token
// either lacks a valid authserver_permissions_generation marker (at least 1) or has a whole-second
// iat not after the rename. Tokens carrying none of those eleven pay no read. See
// permissionRenameAccessToken.
//
// Next, its issuing flow (#968 decisions 1 to 4 and 6): a client's own token (no auth_time) is
// live only while its client's client credentials flow is on; a user's token without grant_id
// only while the implicit flow is on for its client by the resolved setting (the client's own, or
// the global setting when the client follows it); and a user's token with grant_id only while the
// flow of its grant — read in the single grant query above — is on for its client (authorization
// code by Client.AuthorizationCodeEnabled, or password by the resolved password setting). The
// admin console's own client has no exemption. See flowAccessToken.
//
// Last, permission authority (#944 decisions 1 to 3, #969 decisions 1 to 6): for every access
// token carrying resource:permission scopes, the user or client must still hold each permission
// directly, through a role or through a group. For a user's token carrying any of the seventeen
// administrative scopes, its client must first still be allowed to request administrative scopes;
// a client's own token is never judged by that switch. OpenID Connect scopes and offline_access
// are not permissions and cost no read. See permissionAccessToken.
//
// A token with no `auth_time` claim is a client's, from the client credentials grant: it has no
// user to check anything about, and is live once its client is, its jti is not stored as revoked,
// its client's client credentials flow is on, and the client still holds every permission scope
// the token carries. `auth_time`, not `sid`, is the "this is a user token" discriminator. sid is
// conditional: password-grant and offline tokens have none, so keying on it would let exactly
// those tokens past every check below.
//
// A user's token is checked for four things, and which apply depends on the token:
//
//  1. The account is still enabled. No handler under /api/v1/account/* checks this for itself, so
//     without it a disabled user keeps working access for the rest of their access token's
//     lifetime (#106 decision 6).
//  2. For a token carrying a `sid`, the session still exists and belongs to the token's own user.
//     The owner comparison backs up issuance rather than duplicating it: a ceremony can no longer
//     bind a grant to someone else's session, so anything refused for it was minted before the fix
//     (#133).
//  3. That session is within its idle and max-lifetime bounds. This is what makes deleting a
//     session take effect immediately despite the JWT remaining cryptographically valid.
//  4. The authentication generation still matches. This is the boundary that survives a
//     credential change: a token authenticated under generation N stops working once the user
//     advances to N+1 (#106 decision 11).
//
// The generation check is deliberately ASYMMETRIC, and it looks wrong until you know why:
//
//   - With a `sid`, the SESSION's generation decides and the token's own claim is IGNORED. That is
//     what lets a self-service password change preserve the caller's own session: the session is
//     promoted forward while the access tokens already issued from it still carry the old value.
//     Checking the claim too would sign that caller out, which is the thing decision 4 exists to
//     avoid.
//   - Without one (offline grants and the password grant), the token's own claim decides, since
//     there is no session to defer to.
//
// A token with no generation claim at all reads as generation 0, as it did for the access tokens
// issued before that feature shipped (#106 decision 15).
//
// settings carry the issuer and bound the session, so every token that gets past its header needs
// them: a nil settings is ErrNoSettings. Any error is a fault, never a refusal: the token's state
// could not be read, and a caller must not answer it as a dead token.
// AccessToken checks an access token outside any transaction, delegating to AccessTokenTx with a
// nil transaction so the route guard, revocation and introspection share one code path with
// transactional write rechecks (#1170 decision 3).
func AccessToken(ctx context.Context, database Database, token oauth.JWTToken, settings *record.Settings,
	now time.Time) (Verdict, error) {
	return AccessTokenTx(ctx, database, nil, token, settings, now)
}

// AccessTokenTx runs AccessToken's checks on tx (or outside any transaction when tx is nil),
// threading tx through every database read so a write transaction that has acquired its row locks
// can re-evaluate the same access token's live authority against current committed state (#1170
// decision 3).
func AccessTokenTx(ctx context.Context, database Database, tx *sql.Tx, token oauth.JWTToken, settings *record.Settings,
	now time.Time) (Verdict, error) {

	if !HasAccessTokenHeader(token) {
		return Verdict{Refusal: NotAnAccessTokenHeader}, nil
	}
	if settings == nil {
		return Verdict{}, ErrNoSettings
	}
	// Exactly, as RFC 9068 section 4 and RFC 7519 section 4.1.1 compare it: StringOrURI values are
	// case-sensitive, and the issuer is a string the server writes, never a URL it normalizes.
	if token.StringClaim("iss") != settings.Issuer {
		return Verdict{Refusal: ForeignIssuer}, nil
	}

	clientIdentifier := token.StringClaim("client_id")
	if clientIdentifier == "" {
		return Verdict{Refusal: ClientNotFound}, nil
	}
	clientRow, namesClientRow, wellFormed := tokenClientRow(token)
	if !wellFormed {
		return Verdict{Refusal: ClientNotFound}, nil
	}
	client, err := database.GetClientByClientIdentifier(ctx, tx, clientIdentifier)
	if err != nil {
		return Verdict{}, errs.Wrap(err, "failed to look up client for bearer token validation")
	}
	if client == nil {
		return Verdict{Refusal: ClientNotFound}, nil
	}
	if namesClientRow && clientRow != client.ID {
		return Verdict{Refusal: ClientNotFound}, nil
	}
	issued, err := issuedToClient(ctx, database, tx, token, client)
	if err != nil {
		return Verdict{}, err
	}
	if !issued {
		return Verdict{Refusal: ClientNotFound}, nil
	}
	if !client.Enabled {
		return Verdict{Refusal: ClientDisabled, Client: client}, nil
	}

	verdict, err := userAccessToken(ctx, database, tx, token, settings, now)
	verdict.Client = client
	if err != nil || !verdict.Live() {
		return verdict, err
	}
	var grantFamily record.RefreshTokenFamilyLiveness
	verdict, grantFamily, err = grantAccessToken(ctx, database, tx, token, verdict)
	if err != nil || !verdict.Live() {
		return verdict, err
	}
	verdict, err = permissionRenameAccessToken(ctx, database, tx, token, verdict)
	if err != nil || !verdict.Live() {
		return verdict, err
	}
	verdict = flowAccessToken(token, settings, grantFamily, verdict)
	if !verdict.Live() {
		return verdict, nil
	}
	return permissionAccessToken(ctx, database, tx, token, verdict)
}

// tokenClientRow reads the client row an access token names in client_internal_id (#710 decision 9):
// the internal id of the client it was issued to, whether it names one, and whether the claim is
// well formed. client_id names the client only by identifier, which a rename can give to another
// client, and a client renamed to it that was created before the token passes issuedToClient, so
// the row is what tells the client holding the identifier now from the one the token was issued
// to. Internal ids are never reused, and the comparison does not depend on time, so a token signed
// while the identifier changed hands, from a request that loaded the earlier holder, names the
// earlier holder's row and is refused.
//
// A token without the claim was issued before it existed, and is judged by issuedToClient alone,
// as it was then. A claim that is present and not a whole number, null included, is one the auth
// server never signs: (0, true, false), and the caller refuses it before reading anything.
//
// The comparison is exact over the whole range of an internal id, an int64. The parser decodes
// every JSON number to a float64, which holds every integer up to 2^53-1 and not every one above,
// where two neighbouring ids decode to the same float64. A claim the float64 holds exactly is read
// from it; a larger one is read as the payload the token's signature covers spells it.
func tokenClientRow(token oauth.JWTToken) (int64, bool, bool) {
	if _, present := token.Claims["client_internal_id"]; !present {
		return 0, false, true
	}
	if clientRow, ok := token.IntClaim("client_internal_id"); ok {
		return clientRow, true, true
	}
	if decoded, isFloat := token.Claims["client_internal_id"].(float64); !isFloat ||
		decoded != math.Trunc(decoded) || decoded < 0 {
		return 0, true, false
	}
	clientRow, ok := signedClientRow(token.TokenBase64)
	return clientRow, true, ok
}

// signedClientRow reads client_internal_id from a compact JWS's payload as written, a whole number
// that fits an int64, and reports whether it is one. A token without its compact serialization
// cannot be read this way and reports false, failing closed.
//
// The payload is decoded into a map, as the token parser decodes it, and the member is looked up
// by its exact name: RFC 7519 section 7.3 compares member names as JSON strings, and a tagged
// struct field would also take a member whose name differs only in case, so the two reads could
// pick different members. Only a JSON number is read; a string spelling one is not.
func signedClientRow(compact string) (int64, bool) {
	segments := strings.Split(compact, ".")
	if len(segments) != 3 {
		return 0, false
	}
	payload, err := base64.RawURLEncoding.DecodeString(segments[1])
	if err != nil {
		return 0, false
	}
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.UseNumber()
	var claims map[string]interface{}
	if err = decoder.Decode(&claims); err != nil {
		return 0, false
	}
	written, isNumber := claims["client_internal_id"].(json.Number)
	if !isNumber {
		return 0, false
	}
	clientRow, err := strconv.ParseInt(written.String(), 10, 64)
	if err != nil || clientRow < 0 {
		return 0, false
	}
	return clientRow, true
}

// issuedToClient reports whether the token was issued to this client and not to a deleted client
// whose identifier it took (#676 decision 6). client_id is all the token names its client by, and a
// new client may take a deleted client's identifier; a token from the client credentials grant or
// the implicit flow has no grant whose deletion would end it, so without this it would work again,
// with its old scopes, under the new client.
//
// The token's iat against the client's created_at decides, in whole seconds, as iat is written. A
// token issued in an earlier second than the client's creation was issued to another client. One
// issued in a later second was issued to this one: its predecessor was deleted before this client
// was created. A token issued in the creation second itself cannot be placed by its claims, so it
// reads the recorded deletion of the identifier, and is refused when the identifier was deleted in
// or after that second: the token was the deleted client's, or this client was created in the very
// second its predecessor was deleted, and its own tokens from that second are refused with them,
// failing closed. Only such a token reads anything.
//
// A token without an integral iat is one the auth server never signs, and is refused unread. A
// client without created_at, which only a row written outside the auth server has, is not judged
// here.
func issuedToClient(ctx context.Context, database AccessTokenOwnerDatabase, tx *sql.Tx, token oauth.JWTToken, client *record.Client) (bool, error) {
	if !client.CreatedAt.Valid {
		return true, nil
	}
	issuedAt, ok := token.IntClaim("iat")
	if !ok {
		return false, nil
	}
	created := client.CreatedAt.Time.Unix()
	if issuedAt != created {
		return issuedAt > created, nil
	}

	deleted, err := database.GetDeletedClientByClientIdentifier(ctx, tx, client.ClientIdentifier)
	if err != nil {
		return false, errs.Wrap(err, "failed to look up a deleted client for bearer token validation")
	}
	return deleted == nil || deleted.DeletedAt.Unix() < issuedAt, nil
}

// grantAccessToken checks the grant (#676 decision 1) after the token, client, user, session and
// generation checks have passed, whose verdict so far is passed in. A token carrying grant_id lives only while its
// grant does: its refresh token family has no revocation record and still has a member that is not
// revoked. So withdrawing consent, making the client public, ending the session behind an offline
// grant and containing a replay each refuse the grant's access tokens at once, though the token
// carries no sid or its session is still there. A rotation keeps the grant live, and so does a
// credential change that preserves the caller's session, since its tokens are promoted, not
// revoked.
//
// A token without grant_id, a client's or one from the implicit flow, has no grant to check, and is
// judged by its own jti instead: see revokedAccessToken. One whose grant_id is present but empty or
// not a string is one the auth server never signs, and is refused without a read.
func grantAccessToken(ctx context.Context, database Database, tx *sql.Tx, token oauth.JWTToken, verdict Verdict) (Verdict, record.RefreshTokenFamilyLiveness, error) {
	if _, hasGrant := token.Claims["grant_id"]; !hasGrant {
		revokedVerdict, err := revokedAccessToken(ctx, database, tx, token, verdict)
		return revokedVerdict, record.RefreshTokenFamilyLiveness{}, err
	}
	grantID := token.StringClaim("grant_id")
	if grantID == "" {
		verdict.Refusal = GrantRevoked
		return verdict, record.RefreshTokenFamilyLiveness{}, nil
	}

	family, err := database.GetRefreshTokenFamilyLiveness(ctx, tx, grantID)
	if err != nil {
		verdict.Refusal = 0
		return verdict, record.RefreshTokenFamilyLiveness{}, errs.Wrap(err, "failed to look up the grant for bearer token validation")
	}
	if !family.Live {
		verdict.Refusal = GrantRevoked
	}
	return verdict, family, nil
}

// revokedAccessToken checks a token without grant_id by its jti, whose verdict so far is passed in
// (#676 decision 1). Such a token, of the client credentials grant or the implicit
// flow, has no grant whose revocation could end it, so the revocation endpoint stores its jti
// instead, and the token is live only while its jti is not stored. A token carrying grant_id never
// reaches here: its grant already answers, so it costs no read of the stored jtis.
//
// One whose jti is absent, empty or not a string is one the auth server never signs, and is refused
// without a read: no revocation could ever store it.
func revokedAccessToken(ctx context.Context, database Database, tx *sql.Tx, token oauth.JWTToken, verdict Verdict) (Verdict, error) {
	jti := token.StringClaim("jti")
	if jti == "" {
		verdict.Refusal = AccessTokenRevoked
		return verdict, nil
	}

	revoked, err := database.IsAccessTokenRevoked(ctx, tx, jti)
	if err != nil {
		verdict.Refusal = 0
		return verdict, errs.Wrap(err, "failed to look up the revoked access token for bearer token validation")
	}
	if revoked {
		verdict.Refusal = AccessTokenRevoked
	}
	return verdict, nil
}

// permissionRenameAccessToken refuses an access token carrying an authserver: permission scope
// whose name was renamed during an upgrade unless the upgraded server issued it after the rename
// (#1126 decision 15).
//
// It runs after the token, client, user, session and grant checks and before the issuing-flow,
// administrative-allowance and permission checks, so a renamed token is never classed as
// temporarily refused (which /auth/revoke would act on) and pays no permission read. It reads
// permission_renames only when the token carries at least one of the eleven authserver: scopes
// added in this release; every other token pays no extra read.
//
// When any carried name appears in permission_renames, the token must carry an integral
// authserver_permissions_generation claim of at least issuance.AuthServerPermissionsGeneration and
// an integral whole-second iat strictly after the rename's time (so a token issued in the very
// second of the rename is refused). Failing either refuses with PermissionRenamed and the first
// offending scope in token scope order.
func permissionRenameAccessToken(ctx context.Context, database Database, tx *sql.Tx, token oauth.JWTToken, verdict Verdict) (Verdict, error) {
	candidates := issuance.AuthServerPermissionsGenerationIdentifiers(token.StringClaim("scope"))
	if len(candidates) == 0 {
		return verdict, nil
	}

	renames, err := database.GetPermissionRenamesByOldIdentifiers(ctx, tx, candidates)
	if err != nil {
		verdict.Refusal = 0
		return verdict, errs.Wrap(err, "failed to look up permission renames for bearer token validation")
	}
	if len(renames) == 0 {
		return verdict, nil
	}

	latestRename := make(map[string]time.Time, len(renames))
	for _, rename := range renames {
		if prev, exists := latestRename[rename.OldPermissionIdentifier]; !exists || rename.RenamedAt.After(prev) {
			latestRename[rename.OldPermissionIdentifier] = rename.RenamedAt
		}
	}

	generation, hasValidGeneration := token.IntClaim(issuance.AuthServerPermissionsGenerationClaim)
	markerValid := hasValidGeneration && generation >= issuance.AuthServerPermissionsGeneration
	issuedAt, hasValidIAT := token.IntClaim("iat")

	for _, ident := range candidates {
		renamedAt, renamed := latestRename[ident]
		if !renamed {
			continue
		}
		if !markerValid || !hasValidIAT || issuedAt <= renamedAt.Unix() {
			verdict.Refusal = PermissionRenamed
			verdict.Scope = builtin.AuthServerResourceIdentifier + ":" + ident
			return verdict, nil
		}
	}
	return verdict, nil
}

// flowAccessToken checks whether the flow that issued the token is still on for its client (#968
// decisions 1 to 4 and 6). It runs after the token, client, user, session, generation and grant/jti
// checks and before the permission check, at no extra database read: a token refused for an earlier
// reason keeps that refusal and is not revocable, whereas a token refused here pays no permission
// read and remains revocable at /auth/revoke. The admin console's own client has no exemption.
//
// A token without auth_time (verdict.User == nil) is a client's own token from the client
// credentials flow, live only while its client is confidential and ClientCredentialsEnabled is
// true. A user's token without grant_id is from the implicit flow, live only while the client's
// resolved implicit setting (client override or global setting) is on. A user's token with
// grant_id is judged by the flow grantAccessToken's single grant read reported: authorization code
// by Client.AuthorizationCodeEnabled, or password by the client's resolved password setting.
func flowAccessToken(token oauth.JWTToken, settings *record.Settings, grantFamily record.RefreshTokenFamilyLiveness, verdict Verdict) Verdict {
	if verdict.User == nil {
		if verdict.Client.IsPublic || !verdict.Client.ClientCredentialsEnabled {
			verdict.Refusal = FlowDisabled
			verdict.Flow = FlowClientCredentials
		}
		return verdict
	}
	if _, hasGrant := token.Claims["grant_id"]; !hasGrant {
		if !verdict.Client.IsImplicitGrantEnabled(settings.ImplicitFlowEnabled) {
			verdict.Refusal = FlowDisabled
			verdict.Flow = FlowImplicit
		}
		return verdict
	}
	if !verdict.Client.IsRefreshIssuingFlowEnabled(grantFamily.IsROPC, settings.ResourceOwnerPasswordCredentialsEnabled) {
		verdict.Refusal = FlowDisabled
		if grantFamily.IsROPC {
			verdict.Flow = FlowPassword
		} else {
			verdict.Flow = FlowAuthorizationCode
		}
	}
	return verdict
}

// permissionAccessToken is AccessToken's last check, of permission authority (#944 decisions 1 to
// 3, #969 decisions 1 to 6). Running it after every other check guarantees that a token dead for
// another reason never pays the extra read, and that a token refused only here is still revocable.
//
// Every resource:permission scope the token carries is checked: custom resource permissions,
// authserver:manage-account, operator-added authserver permissions, and the seventeen
// administrative scopes. OpenID Connect claim scopes and offline_access are not permissions and
// cost no read.
//
// For a user's token (verdict.User != nil), if it carries any of the seventeen administrative
// scopes, its client must first still be allowed to request administrative scopes
// (record.Client.MayRequestAdministrativeScopes, which always admits the admin console's own
// client and costs no read). Then one query (GetUserPermissionScopes) reads every permission
// scope the user holds directly, through a role, or through a group (its own permissions or its
// roles).
//
// For a client's own token (client credentials, verdict.User == nil), the allowance switch does
// not apply, and one query (GetClientPermissionScopes) reads every permission scope the client
// holds directly, through a role, or through a group (its own permissions or its roles). In both
// cases every permission scope the token carries must appear in the held set.
func permissionAccessToken(ctx context.Context, database Database, tx *sql.Tx, token oauth.JWTToken, verdict Verdict) (Verdict, error) {
	required := permissionScopes(token)
	if len(required) == 0 {
		return verdict, nil
	}

	var (
		held []string
		err  error
	)
	if verdict.User != nil {
		if !verdict.Client.MayRequestAdministrativeScopes() {
			for _, scope := range required {
				if permissions.IsAdministrativeScope(scope) {
					verdict.Refusal = AdministrativeScopeNotAllowed
					verdict.Scope = scope
					return verdict, nil
				}
			}
		}
		held, err = database.GetUserPermissionScopes(ctx, tx, verdict.User.ID)
		if err != nil {
			verdict.Refusal = 0
			return verdict, errs.Wrap(err, "failed to look up the user's permissions for bearer token validation")
		}
		verdict.UserPermissionScopesLoaded = true
		for _, scope := range held {
			if permissions.IsAdministrativeScope(scope) {
				verdict.UserIsAdministrator = true
				break
			}
		}
	} else {
		held, err = database.GetClientPermissionScopes(ctx, tx, verdict.Client.ID)
		if err != nil {
			verdict.Refusal = 0
			return verdict, errs.Wrap(err, "failed to look up the client's permissions for bearer token validation")
		}
	}

	heldSet := make(map[string]bool, len(held))
	for _, scope := range held {
		heldSet[scope] = true
	}
	for _, scope := range required {
		if !heldSet[scope] {
			verdict.Refusal = PermissionNotHeld
			verdict.Scope = scope
			return verdict, nil
		}
	}
	return verdict, nil
}

// permissionScopes returns every resource:permission scope the token carries, in the order the
// scope claim names them, deduplicated. OpenID Connect claim scopes and offline_access are not
// permissions and are not returned. A token carrying none returns nil.
func permissionScopes(token oauth.JWTToken) []string {
	var (
		scopes []string
		seen   map[string]struct{}
	)
	for _, s := range oidc.SplitScope(token.StringClaim("scope")) {
		if !permissions.IsResourceScope(s) {
			continue
		}
		if seen == nil {
			seen = make(map[string]struct{})
		}
		if _, dup := seen[s]; dup {
			continue
		}
		seen[s] = struct{}{}
		scopes = append(scopes, s)
	}
	return scopes
}

// userAccessToken is AccessToken's checks of the user, the session and the generation, for a token
// whose own checks and client have passed.
func userAccessToken(ctx context.Context, database Database, tx *sql.Tx, token oauth.JWTToken, settings *record.Settings,
	now time.Time) (Verdict, error) {

	if !IsUserBoundToken(token) {
		return Verdict{Refusal: Live}, nil
	}

	subject, hasSubject := Subject(token)
	if !hasSubject {
		return Verdict{Refusal: BlankSubject}, nil
	}

	user, err := database.GetUserBySubject(ctx, tx, subject)
	if err != nil {
		return Verdict{}, errs.Wrap(err, "failed to look up user for bearer token validation")
	}
	if user == nil {
		return Verdict{Refusal: UserNotFound}, nil
	}
	if !user.Enabled {
		return Verdict{Refusal: UserDisabled, User: user}, nil
	}

	sid := token.StringClaim("sid")
	if sid == "" {
		// Offline grant or password grant: no session to defer to, so the token's own generation
		// claim decides. A malformed claim is refused on !wellFormed, before the comparison, so it
		// can never collide with a stored generation.
		generation, wellFormed := tokenGeneration(token)
		if !wellFormed || generation != user.AuthStateGeneration {
			return Verdict{Refusal: TokenGenerationSuperseded, User: user}, nil
		}
		return Verdict{Refusal: Live, User: user}, nil
	}

	session, err := database.GetUserSessionBySessionIdentifier(ctx, tx, sid)
	if err != nil {
		return Verdict{User: user, SessionIdentifier: sid},
			errs.Wrap(err, "failed to look up user session for bearer token validation")
	}
	if session == nil {
		return Verdict{Refusal: SessionNotFound, User: user, SessionIdentifier: sid}, nil
	}

	// The session has to belong to the token's user. Nothing else here compares the two: the
	// lifetime check reads dates and the generation check reads a counter, so a token whose `sid`
	// names another user's session would otherwise be governed by that session in every respect,
	// ending when its owner's session ends and staying alive while its owner keeps using the browser
	// (#133).
	//
	if session.UserID != user.ID {
		return Verdict{Refusal: SessionOfAnotherUser, User: user, SessionIdentifier: sid, Session: session}, nil
	}

	idleTimeout, maxLifetime := settings.UserSessionLifetimes(session)
	if !session.IsValid(now, idleTimeout, maxLifetime, nil) {
		return Verdict{Refusal: SessionExpired, User: user, SessionIdentifier: sid, Session: session}, nil
	}

	// The SESSION's generation, not the token's. See the asymmetry note above: the token's own
	// claim is deliberately not consulted on this branch.
	if session.AuthStateGeneration != user.AuthStateGeneration {
		return Verdict{Refusal: SessionGenerationSuperseded, User: user, SessionIdentifier: sid, Session: session}, nil
	}

	return Verdict{Refusal: Live, User: user, SessionIdentifier: sid, Session: session}, nil
}

// HasAccessTokenHeader reports whether the token's JOSE header typ is at+jwt, which RFC 9068
// section 4 says a resource server MUST require, accepting application/at+jwt too. A typ is a media
// type, compared without regard to case (RFC 7515 section 4.1.9).
func HasAccessTokenHeader(token oauth.JWTToken) bool {
	typ, _ := token.Header["typ"].(string)
	return strings.EqualFold(typ, issuance.AccessTokenHeaderType) ||
		strings.EqualFold(typ, "application/"+issuance.AccessTokenHeaderType)
}

// tokenGeneration reads a token's authentication generation, reporting validity as a second
// return value rather than in band.
//
// An ABSENT claim is generation 0, and valid. That is what keeps access tokens issued before
// this feature shipped working until their user's generation first advances (#106 decision
// 15). Presence is tested against the raw claim map because IntClaim reports only whether
// a PRESENT claim parsed, so it returns (0, false) for both absent and malformed; conflating
// them would reject every legacy token.
//
// A malformed claim is (0, false), and callers must reject on !ok BEFORE comparing. Do not
// reintroduce an in-band sentinel such as -1: `auth_state_generation` is a signed
// BIGINT/INTEGER on all four engines with no nonnegative constraint, so any sentinel value a
// caller might compare against is also a value a user row can legitimately hold, and a user
// sitting on it would accept every malformed claim.
func tokenGeneration(token oauth.JWTToken) (int64, bool) {
	if _, present := token.Claims["auth_state_generation"]; !present {
		return 0, true
	}
	return token.IntClaim("auth_state_generation")
}
