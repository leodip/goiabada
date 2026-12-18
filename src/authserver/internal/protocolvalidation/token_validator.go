package protocolvalidation

import (
	"context"
	"database/sql"
	"log/slog"
	"net/http"

	"github.com/leodip/goiabada/core/errs"

	"github.com/leodip/goiabada/authserver/internal/clientauth"
	"github.com/leodip/goiabada/authserver/internal/encryption"
	"github.com/leodip/goiabada/authserver/internal/legaldocuments"
	"github.com/leodip/goiabada/authserver/internal/liveness"
	"github.com/leodip/goiabada/authserver/internal/oidc"
	"github.com/leodip/goiabada/authserver/internal/passwordhash"
	"github.com/leodip/goiabada/authserver/internal/permissions"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/signinmethods"
	"github.com/leodip/goiabada/core/oauth"
)

type PermissionChecker interface {
	UserHasScopePermission(ctx context.Context, userID int64, scope string) (bool, error)
}

type TokenParser interface {
	DecodeAndValidateTokenString(ctx context.Context, token string, withExpirationCheck bool) (*oauth.JWTToken, error)
}

// tokenValidatorDatabase is what the token request validator needs: the client, the grant being
// presented, and the consent and permissions that decide the scope. A refresh token's state is
// read through the refresh token check, liveness.RefreshToken.
type tokenValidatorDatabase interface {
	clientauth.Database
	permissions.ScopeResolverDatabase
	liveness.RefreshDatabase
	legaldocuments.Database
	signinmethods.AccountLookupDatabase

	ClientLoadRedirectURIs(ctx context.Context, tx *sql.Tx, client *record.Client) error
	CodeLoadClient(ctx context.Context, tx *sql.Tx, code *record.Code) error
	CodeLoadUser(ctx context.Context, tx *sql.Tx, code *record.Code) error
	GetClientPermissionScopes(ctx context.Context, tx *sql.Tx, clientID int64) ([]string, error)
	GetCodeByCodeHash(ctx context.Context, tx *sql.Tx, codeHash string, used bool) (*record.Code, error)
	GetConsentByUserIDAndClientID(ctx context.Context, tx *sql.Tx, userID int64, clientID int64) (*record.UserConsent, error)
	GetUserBySubject(ctx context.Context, tx *sql.Tx, subject string) (*record.User, error)
	GetUserSessionBySessionIdentifier(ctx context.Context, tx *sql.Tx, sessionIdentifier string) (*record.UserSession, error)
}

type TokenValidator struct {
	database          tokenValidatorDatabase
	tokenParser       TokenParser
	permissionChecker PermissionChecker
	// clients authenticates the client, in one Authenticate call before anything else of the
	// request is read, the call the revocation endpoint makes (#437, #676, #905 decision 2).
	clients *clientauth.Authenticator
	// accountResolver resolves the password grant's username through the shared policy-aware
	// sign-in account resolver (#1109 decision 8).
	accountResolver *signinmethods.AccountResolver
	// registry is the sign-in method registry whose holding predicate gates password grants and
	// password-grant refreshes (#1109 decision 7).
	registry *signinmethods.Registry
	// verifyPassword is the password comparison the password grant makes, a field so a test can
	// see which hash each refusal compared against (#681).
	verifyPassword func(hashedPassword string, password string) bool
	// legalDocuments answers what a user owes the acceptance step, which the password grant cannot
	// show and so refuses while anything is owed (#622 decision 7).
	legalDocuments *legaldocuments.Reader
}

func NewTokenValidator(database tokenValidatorDatabase, tokenParser TokenParser,
	permissionChecker PermissionChecker, dataCipher *encryption.DataCipher) *TokenValidator {
	return &TokenValidator{
		database:          database,
		tokenParser:       tokenParser,
		permissionChecker: permissionChecker,
		clients:           clientauth.NewAuthenticator(database, dataCipher),
		accountResolver:   signinmethods.NewAccountResolver(database),
		registry:          signinmethods.Default(),
		verifyPassword:    passwordhash.Verify,
		legalDocuments:    legaldocuments.NewReader(database),
	}
}

// WithRegistry configures the sign-in method registry; nil uses signinmethods.Default().
func (val *TokenValidator) WithRegistry(registry *signinmethods.Registry) *TokenValidator {
	if registry == nil {
		registry = signinmethods.Default()
	}
	val.registry = registry
	return val
}

func (val *TokenValidator) registryOrDefault() *signinmethods.Registry {
	if val.registry == nil {
		return signinmethods.Default()
	}
	return val.registry
}

type ValidateTokenRequestInput struct {
	GrantType    oidc.GrantType
	Code         string
	RedirectURI  string
	CodeVerifier string
	ClientID     string
	ClientSecret string
	// ClientAuthMethod is how the request presented ClientSecret, which a client that registered
	// itself is held to (#708).
	ClientAuthMethod clientauth.Method
	Scope            string
	RefreshToken     string
	// Username and Password are used for ROPC grant (RFC 6749 Section 4.3)
	Username string
	Password string
	// DPoPThumbprint is the RFC 7638 thumbprint of the key the request's valid DPoP proof was signed
	// with, empty when the request carries no proof (RFC 9449 section 5). A refresh of a token bound
	// to a key is refused unless it is that key's (#42 decision 11).
	DPoPThumbprint string
}

// TokenGrant is what a validated token request is: one type per grant, declared beside the method
// that validates it in token_grant_<grant>.go and carrying only what that grant proved. The token
// handler dispatches on the type, where it used to infer the grant from which fields of one shared
// result were filled, the refresh token's shape included, which a nil code entity stood for (#437).
type TokenGrant interface {
	GrantType() oidc.GrantType
}

// ValidateTokenRequest validates a token endpoint request. It answers everything about the client
// first, the same for every grant: the client_id, the client, whether it is enabled, its
// authentication and its DPoP requirement. Only then does it read grant_type and the scope's syntax,
// and hand the request to the grant's own method, one per grant in token_grant_<grant>.go (#437,
// #905).
func (val *TokenValidator) ValidateTokenRequest(ctx context.Context, settings *record.Settings,
	input *ValidateTokenRequestInput) (TokenGrant, error) {

	// The client is found and authenticated in one call before anything else of the request is
	// read: a missing client_id, an unknown client, a disabled one, and then a confidential client's
	// missing or wrong secret or one sent by a method it is not registered for, and a public
	// client's superfluous secret. RFC 6749 section 5.2 words unauthorized_client for "the
	// authenticated client" and section 4.1.3 authenticates the client before it verifies the code,
	// so a caller without the secret learns nothing of the request's grant: not whether it is
	// accepted here, nor whether it is on for the client, nor whether a code exists (#905 decisions
	// 1 to 3, #942).
	authResult, err := val.clients.AuthenticateWithResult(ctx, input.ClientID, input.ClientSecret, input.ClientAuthMethod)
	if err != nil {
		return nil, err
	}
	client := authResult.Client

	// The DPoP requirement depends on the client alone and covers every token request, so it is
	// answered right after the client authenticates and before grant_type is read: nothing of the
	// grant is looked at for a request refused here, no password compared, no code or refresh token
	// read (#905 decision 4, #42 decision 12).
	if err := refuseWithoutRequiredProof(ctx, client, input); err != nil {
		return nil, err
	}

	// RFC 6749 section 5.2 reserves unsupported_grant_type for a grant type the authorization
	// server does not support, and section 4 makes grant_type a required parameter of every token
	// request (4.1.3, 4.3.2, 4.4.2, 6). An absent one is therefore a missing required parameter,
	// invalid_request, and not a value the server failed to recognise. Read after the client is
	// authenticated, as an unrecognised grant_type below is; TestValidateTokenRequest holds the
	// order (#573, #905 decision 2).
	if len(input.GrantType) == 0 {
		return nil, oauth.NewErrorDetailWithHTTPStatus("invalid_request",
			"Missing required grant_type parameter.", http.StatusBadRequest)
	}

	// Whether the grant is redeemed here at all is the grant table's answer, read after the
	// client is authenticated, as the missing grant_type above is (#437, #905 decision 2).
	if !input.GrantType.AcceptedAtTokenEndpoint() {
		return nil, oauth.NewErrorDetailWithHTTPStatus("unsupported_grant_type", "Unsupported grant_type.",
			http.StatusBadRequest)
	}

	// The scope, judged and normalized here, once the client has authenticated and grant_type is
	// accepted, and before the grant's own method reads it: a malformed scope is a fault of the
	// request like any other, so a wrong secret or a missing required proof is answered first (#905
	// decisions 2 and 4). It reaches the validator as the request gave it.
	//
	// A scope that is not well formed, one space between each two values and none at either end (RFC
	// 6749 section 3.3), is refused as invalid_scope for the grants that read it, before it is
	// normalized, since normalizing would hide the runs of spaces it is refused for (#244). That
	// covers a scope of spaces alone, which is refused rather than treated as omitted. An explicitly
	// empty `scope=` is not refused: the handler cannot tell it from an absent parameter, RFC 6749
	// section 3.1 treats a parameter sent without a value as omitted, and plenty of clients serialize
	// empty values. The authorization code grant never reads the scope, so its scope is not judged.
	//
	// The refusal and the normalization stay together, and ahead of every grant's method: the client
	// credentials grant reads an empty scope as "everything the client holds", so normalizing "   " to
	// "" without refusing it first would turn a malformed least-privilege request into a maximal one,
	// and judging it after that grant's `len(input.Scope) == 0` test would skip the expansion and
	// answer a 500 from the issuer.
	//
	// The refusal is ErrMalformedScope, which the token handler leaves out of the scope denial audit:
	// it comes before the grant authenticates its principal, a user's password or a refresh token.
	// The message is grant-neutral, since the three grants that read the scope treat an omitted one
	// differently.
	if input.GrantType.ReadsScope() {
		if err := ValidateSpaceDelimited("scope", "invalid_scope", input.Scope); err != nil {
			return nil, err
		}
	}
	input.Scope = oidc.NormalizeScope(input.Scope)

	switch input.GrantType {
	case oidc.GrantTypeAuthorizationCode:
		grant, err := val.validateAuthorizationCodeGrant(ctx, client, input)
		if err != nil {
			return nil, err
		}
		if authResult.RotationPending {
			grant.AdminConsoleSecretSlot = authResult.Slot
			grant.AdminConsoleSecretRotationID = authResult.RotationID
		}
		return grant, nil
	case oidc.GrantTypeClientCredentials:
		return asTokenGrant(val.validateClientCredentialsGrant(ctx, client, input))
	case oidc.GrantTypeRefreshToken:
		return asTokenGrant(val.validateRefreshTokenGrant(ctx, settings, client, input))
	case oidc.GrantTypePassword:
		return asTokenGrant(val.validatePasswordGrant(ctx, settings, client, input))
	default:
		// Reachable only if the grant table accepts a grant this switch has no arm for; the
		// validator's tests hold the two in agreement.
		return nil, errs.Errorf("grant type %q is accepted at the token endpoint but has no validation", input.GrantType)
	}
}

// ClientRequiresDPoPMessage refuses a token request without a DPoP proof from a client set to
// "Require DPoP for token requests" (#42 decision 12).
const ClientRequiresDPoPMessage = "This client requires a DPoP proof with every token request."

// refuseWithoutRequiredProof refuses a token request that carries no DPoP proof from a client that
// requires DPoP, 400 invalid_dpop_proof with a Warn record, as a refused client authentication is
// (RFC 9449 section 5.2: the server MUST reject token requests from such a client that do not
// contain the DPoP header). input.DPoPThumbprint is empty exactly when the request had no DPoP
// header: a header whose proof failed was refused at the endpoint, before the validator ran.
//
// ValidateTokenRequest calls it once, right after the client authenticates, so a wrong secret is
// still invalid_client and a stranger cannot learn the setting, and before grant_type is read. The
// Warn record therefore carries grant_type as the request gave it, which can be empty or a value the
// endpoint does not accept (#905 decision 4).
func refuseWithoutRequiredProof(ctx context.Context, client *record.Client, input *ValidateTokenRequestInput) error {
	if !client.DPoPBoundAccessTokens || input.DPoPThumbprint != "" {
		return nil
	}
	slog.WarnContext(ctx, "token request refused: the client requires dpop",
		"client_identifier", client.ClientIdentifier,
		"grant_type", input.GrantType.String())
	return oauth.NewErrorDetailWithHTTPStatus("invalid_dpop_proof", ClientRequiresDPoPMessage, http.StatusBadRequest)
}

// asTokenGrant hands a grant method's answer back as a TokenGrant. A refusal comes back as a nil
// interface, never as an interface holding a nil pointer, which compares unequal to nil and would
// read as a grant to any caller that checked the grant rather than the error.
func asTokenGrant[G TokenGrant](grant G, err error) (TokenGrant, error) {
	if err != nil {
		return nil, err
	}
	return grant, nil
}

func (o *TokenValidator) WithSubjectLimit(limit signinmethods.SubjectLimit) *TokenValidator {
	o.accountResolver.Limit = limit
	return o
}
