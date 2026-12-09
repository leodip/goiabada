// Package clientauth authenticates the client calling an endpoint, RFC 6749 section 2.3, from the
// plain values its request presented: the client identifier and the secret, however they arrived.
// It owns the refusals and their wording, so every endpoint that authenticates a client answers a
// failure the one way. Reading the credentials off a request, and logging a refusal, are the
// handlers' (#676 decision 9).
//
// Authenticate is the whole of it, FindClient and then VerifySecret, and is the call the token and
// revocation endpoints make once the credentials are read off the request, before they judge
// anything else it asks for: whatever else a request got wrong, a client that fails to
// authenticate is told that first (#905 decision 2).
// AuthenticateConfidential is the call of an endpoint a public client may not call, the
// introspection endpoint.
package clientauth

import (
	"bytes"
	"context"
	"crypto/subtle"
	"database/sql"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/leodip/goiabada/authserver/internal/encryption"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/oauth"
)

// ChallengeRealm is the realm of every challenge this server writes, the Basic challenge below and
// the Bearer challenge of /userinfo and the admin and account APIs, which middleware.BearerRealm
// names. RFC 7617 section 2 makes the realm REQUIRED on a Basic challenge, RFC 6750 section 3 wants
// an auth-param on every Bearer one, and RFC 9110 section 11.5 defines a protection space as the
// origin plus the realm, so one value keeps this server one protection space. It is declared here,
// in the lowest package that writes a challenge: protocolvalidation imports this package and
// middleware imports both, never the reverse (#435, #437).
const ChallengeRealm = "goiabada"

// BasicChallenge is the WWW-Authenticate value on every invalid_client, whether the client sent
// its credentials in the Authorization header or in the form body. RFC 9110 section 15.5.2 requires
// a challenge on every 401, and RFC 7617 section 2 a quoted realm on a Basic one; before #437 only a
// failed Basic attempt got one, and a bare "Basic" at that.
const BasicChallenge = `Basic realm="` + ChallengeRealm + `"`

const clientSecretRequiredErrorMsg = "This client is configured as confidential (not public), which means a client_secret is required for authentication. Please provide a valid client_secret to proceed."

// One message for a superfluous secret, so the grants that refuse one cannot drift into several
// spellings of one fact (#245). Shared with the admin console's start check in core/oauth (#1033).
const clientSecretNotRequiredErrorMsg = oauth.PublicClientSecretNotRequiredDescription

// The one answer a wrong secret gets, whichever grant carried it. Client credentials and password
// answered a shorter text until #437, so the same failure read two ways depending on the grant.
// Shared with the admin console's start check in core/oauth (#1033).
const wrongClientSecretErrorMsg = oauth.WrongClientSecretDescription

// AuthenticateConfidential's refusal of a public client.
const publicClientCannotIntrospectErrorMsg = "This client is configured as public, and a public client cannot introspect tokens. Introspect as a confidential client."

// UnreadableBasicCredentials' description.
const unreadableBasicCredentialsErrorMsg = "Client authentication failed: the Basic credentials in the Authorization header could not be read."

// BasicCredentialsNamingNoClient's description.
const basicCredentialsNamingNoClientErrorMsg = "Client authentication failed: the Basic credentials in the Authorization header name no client."

// The refusals of a client held to the method it registered (#708 decision 2), keyed by that
// method: each names it and where the secret goes.
var registeredMethodErrorMsgs = map[string]string{
	string(ClientSecretBasic): "Client authentication failed: this client is registered for client_secret_basic. Send the client_secret in the Authorization header.",
	string(ClientSecretPost):  "Client authentication failed: this client is registered for client_secret_post. Send the client_secret in the request body.",
}

// FindClient's refusals. ClientDoesNotExistDescription and ClientDisabledDescription are shared
// with the admin console's start check in core/oauth (#1033).
const (
	clientIDMissingErrorMsg    = "Missing required client_id parameter."
	clientDoesNotExistErrorMsg = oauth.ClientDoesNotExistDescription
	clientDisabledErrorMsg     = oauth.ClientDisabledDescription
)

// Method is how a request presented its client secret, named as discovery's
// token_endpoint_auth_methods_supported and RFC 7591 section 2 name them.
type Method string

const (
	// ClientSecretBasic is the secret in the Authorization header's Basic credentials.
	ClientSecretBasic Method = "client_secret_basic"
	// ClientSecretPost is the secret in the request body's client_secret.
	ClientSecretPost Method = "client_secret_post"
	// MethodNone is a request that presented no secret.
	MethodNone Method = "none"
)

// SecretSlot identifies which secret slot authenticated admin-console-client during a pending
// staged secret rotation (#1033). Empty outside a pending rotation.
type SecretSlot string

const (
	SecretSlotNone    SecretSlot = ""
	SecretSlotCurrent SecretSlot = "current"
	SecretSlotStaged  SecretSlot = "staged"
)

// AuthResult is the outcome of AuthenticateWithResult / AuthenticateConfidentialWithResult.
// RotationPending is true only for admin-console-client while a staged secret rotation is active;
// Slot then names whether the request authenticated with the current or the staged secret, and
// RotationID binds follow-up sign-in verification writes to that exact rotation row.
type AuthResult struct {
	Client          *record.Client
	Slot            SecretSlot
	RotationID      int64
	RotationPending bool
}

// Database is what client authentication reads and records: the client the request names, and, for
// admin-console-client only, any pending staged secret rotation and its usage timestamps.
type Database interface {
	GetClientByClientIdentifier(ctx context.Context, tx *sql.Tx, clientIdentifier string) (*record.Client, error)
	GetAdminConsoleSecretRotationByClientID(ctx context.Context, tx *sql.Tx, clientID int64) (*record.AdminConsoleSecretRotation, error)
	RecordAdminConsoleSecretRotationUsage(ctx context.Context, tx *sql.Tx, rotationID int64, usedStaged bool, verifiedFreshAdminSignIn bool, at time.Time) (bool, error)
}

// Authenticator authenticates clients against the stored clients, opening their secrets with the
// process's data cipher.
type Authenticator struct {
	database   Database
	dataCipher *encryption.DataCipher
}

func NewAuthenticator(database Database, dataCipher *encryption.DataCipher) *Authenticator {
	return &Authenticator{database: database, dataCipher: dataCipher}
}

// Authenticate returns the client clientIdentifier names once presentedSecret, presented by method,
// authenticates it, or the refusal: FindClient's, then VerifySecret's. A public client is authenticated by its
// identifier alone. A refusal is an *oauth.ErrorDetail; any other error is a fault, the database's
// or the cipher's, and says nothing about the client.
func (a *Authenticator) Authenticate(ctx context.Context, clientIdentifier, presentedSecret string, method Method) (*record.Client, error) {
	result, err := a.AuthenticateWithResult(ctx, clientIdentifier, presentedSecret, method)
	if err != nil {
		return nil, err
	}
	return result.Client, nil
}

// AuthenticateWithResult is Authenticate plus the staged secret rotation state for
// admin-console-client (#1033). For every other client, RotationPending is always false and no
// rotation row is read.
func (a *Authenticator) AuthenticateWithResult(ctx context.Context, clientIdentifier, presentedSecret string, method Method) (AuthResult, error) {
	client, err := a.FindClient(ctx, clientIdentifier)
	if err != nil {
		return AuthResult{}, err
	}
	return a.verifyAndRecord(ctx, client, presentedSecret, method)
}

// AuthenticateConfidential is Authenticate for an endpoint whose callers MUST authenticate, the
// introspection endpoint (RFC 7662 section 4, #676 decision 9). A public client holds nothing to
// authenticate with, so it is refused as a client that failed to authenticate, invalid_client, before
// its secret is looked at: whether it sent one or not, it gets the one answer.
func (a *Authenticator) AuthenticateConfidential(ctx context.Context, clientIdentifier, presentedSecret string, method Method) (*record.Client, error) {
	result, err := a.AuthenticateConfidentialWithResult(ctx, clientIdentifier, presentedSecret, method)
	if err != nil {
		return nil, err
	}
	return result.Client, nil
}

// AuthenticateConfidentialWithResult is AuthenticateConfidential plus the staged secret rotation
// state for admin-console-client (#1033).
func (a *Authenticator) AuthenticateConfidentialWithResult(ctx context.Context, clientIdentifier, presentedSecret string, method Method) (AuthResult, error) {
	client, err := a.FindClient(ctx, clientIdentifier)
	if err != nil {
		return AuthResult{}, err
	}
	if client.IsPublic {
		return AuthResult{}, invalidClientError(publicClientCannotIntrospectErrorMsg)
	}
	return a.verifyAndRecord(ctx, client, presentedSecret, method)
}

func (a *Authenticator) verifyAndRecord(ctx context.Context, client *record.Client, presentedSecret string, method Method) (AuthResult, error) {
	if !client.IsSystemLevelClient() || client.IsPublic {
		if err := a.VerifySecret(client, presentedSecret, method); err != nil {
			return AuthResult{}, err
		}
		return AuthResult{Client: client}, nil
	}

	rotation, err := a.database.GetAdminConsoleSecretRotationByClientID(ctx, nil, client.ID)
	if err != nil {
		return AuthResult{}, err
	}
	if rotation == nil {
		verifyErr := a.VerifySecret(client, presentedSecret, method)
		if verifyErr == nil {
			return AuthResult{Client: client}, nil
		}
		// If Complete promoted a staged secret between FindClient and reading the rotation row,
		// re-read the client once so a request using the newly promoted secret does not fail with
		// a spurious invalid_client during the transition.
		var oauthErr *oauth.ErrorDetail
		if errors.As(verifyErr, &oauthErr) && oauthErr.Code() == "invalid_client" && len(presentedSecret) > 0 {
			freshClient, refreshErr := a.database.GetClientByClientIdentifier(ctx, nil, client.ClientIdentifier)
			if refreshErr == nil && freshClient != nil && freshClient.Enabled && !freshClient.IsPublic &&
				!bytes.Equal(freshClient.ClientSecretEncrypted, client.ClientSecretEncrypted) {
				if retryErr := a.VerifySecret(freshClient, presentedSecret, method); retryErr == nil {
					return AuthResult{Client: freshClient}, nil
				}
			}
		}
		return AuthResult{}, verifyErr
	}

	slot, err := a.verifySecretWithStaged(client, rotation.StagedSecretEncrypted, presentedSecret, method)
	if err != nil {
		return AuthResult{}, err
	}

	// Fail closed if usage recording fails so neither Complete nor Cancel can miss an active secret
	// use. Binding the update to rotation.ID also detects a concurrent Complete or Cancel.
	recorded, recErr := a.database.RecordAdminConsoleSecretRotationUsage(ctx, nil, rotation.ID, slot == SecretSlotStaged, false, time.Now().UTC())
	if recErr != nil {
		slog.ErrorContext(ctx, "unable to record admin console client secret rotation usage", "error", recErr)
		return AuthResult{}, errs.Wrap(recErr, "unable to record admin console client secret rotation usage")
	}
	if !recorded {
		// The rotation row ended concurrently (Complete or Cancel). Re-verify against the committed
		// client secret so a cancelled staged secret or a retired old secret is never accepted.
		freshClient, refreshErr := a.database.GetClientByClientIdentifier(ctx, nil, client.ClientIdentifier)
		if refreshErr != nil {
			return AuthResult{}, refreshErr
		}
		if freshClient == nil {
			return AuthResult{}, invalidClientError(clientDoesNotExistErrorMsg)
		}
		if !freshClient.Enabled {
			return AuthResult{}, invalidClientError(clientDisabledErrorMsg)
		}
		if freshClient.IsPublic {
			return AuthResult{}, invalidClientError(wrongClientSecretErrorMsg)
		}
		if verifyErr := a.VerifySecret(freshClient, presentedSecret, method); verifyErr != nil {
			return AuthResult{}, verifyErr
		}
		return AuthResult{Client: freshClient}, nil
	}

	slog.InfoContext(ctx, "admin console client authenticated during secret rotation",
		"secret_slot", string(slot))
	return AuthResult{
		Client:          client,
		Slot:            slot,
		RotationID:      rotation.ID,
		RotationPending: true,
	}, nil
}

func (a *Authenticator) verifySecretWithStaged(client *record.Client, stagedSecretEncrypted []byte, presentedSecret string, method Method) (SecretSlot, error) {
	if description, held := registeredMethodErrorMsgs[client.TokenEndpointAuthMethod]; held &&
		method != MethodNone && string(method) != client.TokenEndpointAuthMethod {
		return SecretSlotNone, invalidClientError(description)
	}
	if len(presentedSecret) == 0 {
		return SecretSlotNone, invalidClientError(clientSecretRequiredErrorMsg)
	}

	// Decrypt each slot independently so an unreadable staged ciphertext does not block a valid
	// current secret (and vice versa). If neither readable slot matches and another slot failed to
	// decrypt, preserve the decryption fault rather than reporting a wrong secret.
	currentSecret, currentErr := a.dataCipher.Decrypt(client.ClientSecretEncrypted)
	stagedSecret, stagedErr := a.dataCipher.Decrypt(stagedSecretEncrypted)

	matchesCurrent := currentErr == nil && subtle.ConstantTimeCompare([]byte(currentSecret), []byte(presentedSecret)) == 1
	matchesStaged := stagedErr == nil && subtle.ConstantTimeCompare([]byte(stagedSecret), []byte(presentedSecret)) == 1
	switch {
	case matchesCurrent:
		return SecretSlotCurrent, nil
	case matchesStaged:
		return SecretSlotStaged, nil
	case currentErr != nil:
		return SecretSlotNone, currentErr
	case stagedErr != nil:
		return SecretSlotNone, stagedErr
	default:
		return SecretSlotNone, invalidClientError(wrongClientSecretErrorMsg)
	}
}

// FindClient returns the enabled client clientIdentifier names. A missing identifier is
// invalid_request, 400, with no challenge: no client was named, so none failed to authenticate
// (#437 decision 9). An unknown client and a disabled one are failed client authentications, RFC
// 6749 section 5.2's invalid_client, whose own example is the unknown client: until #437 they
// answered invalid_request and invalid_grant at 400. The descriptions are unchanged.
func (a *Authenticator) FindClient(ctx context.Context, clientIdentifier string) (*record.Client, error) {
	if len(clientIdentifier) == 0 {
		return nil, oauth.NewErrorDetailWithHTTPStatus("invalid_request",
			clientIDMissingErrorMsg, http.StatusBadRequest)
	}

	client, err := a.database.GetClientByClientIdentifier(ctx, nil, clientIdentifier)
	if err != nil {
		return nil, err
	}
	if client == nil {
		return nil, ClientDoesNotExist()
	}
	if !client.Enabled {
		return nil, invalidClientError(clientDisabledErrorMsg)
	}
	return client, nil
}

// VerifySecret checks the secret a request presented for client, which FindClient found, by method,
// how the request presented it.
//
// A confidential client must present its secret (RFC 6749 section 3.2.1); a missing or wrong one
// is invalid_client. The comparison is constant-time.
//
// A confidential client that registered itself is held to the method it registered (#708 decisions 1
// and 2): a secret presented by the other is refused invalid_client before it is compared, so the
// answer is the same whether it is right or wrong, and does not confirm a secret sent by a method the
// client never registered. OpenID Connect Core 1.0 section 12.1 has the client authenticate by its
// registered method, and RFC 6749 section 5.2 names an unsupported authentication method under
// invalid_client. A request that presents no secret is answered the missing secret, as before: it
// used no method to refuse. A client whose stored method is empty, every client not held to one,
// accepts both.
//
// A public client that presents a secret is refused invalid_request. That is symmetry, not a
// defect fix (#245 decision 11): no specification requires refusing a superfluous secret and
// nothing was exposed by ignoring one; what it buys is that one request gets one answer whichever
// grant carries it. At the token endpoint it is answered before grant_type is read, so every grant
// answers it first, the client credentials grant's refusal of a public client included (#905
// decision 3).
func (a *Authenticator) VerifySecret(client *record.Client, presentedSecret string, method Method) error {
	if client.IsPublic {
		if len(presentedSecret) > 0 {
			return oauth.NewErrorDetailWithHTTPStatus("invalid_request",
				clientSecretNotRequiredErrorMsg, http.StatusBadRequest)
		}
		return nil
	}

	if description, held := registeredMethodErrorMsgs[client.TokenEndpointAuthMethod]; held &&
		method != MethodNone && string(method) != client.TokenEndpointAuthMethod {
		return invalidClientError(description)
	}
	if len(presentedSecret) == 0 {
		return invalidClientError(clientSecretRequiredErrorMsg)
	}

	clientSecret, err := a.dataCipher.Decrypt(client.ClientSecretEncrypted)
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare([]byte(clientSecret), []byte(presentedSecret)) != 1 {
		return invalidClientError(wrongClientSecretErrorMsg)
	}
	return nil
}

// UnreadableBasicCredentials is the refusal of a request whose Authorization header names the Basic
// scheme but whose credentials cannot be read: none, not base64, or no colon once decoded. The client
// tried the header, so RFC 6749 section 5.2 requires the 401 with the challenge of the scheme it used,
// and the body is not read in its place (#707 decision 12). No client was identified.
func UnreadableBasicCredentials() *oauth.ErrorDetail {
	return invalidClientError(unreadableBasicCredentialsErrorMsg)
}

// ClientDoesNotExist is the refusal of a request naming an identifier no client holds, FindClient's.
// The password grant answers it too when the client it named was renamed before its first refresh
// token was written, so the request named an identifier the client no longer holds (#710
// decision 5).
func ClientDoesNotExist() *oauth.ErrorDetail {
	return invalidClientError(clientDoesNotExistErrorMsg)
}

// BasicCredentialsNamingNoClient is the refusal of Basic credentials that can be read but name no
// client: nothing comes before the colon, as in ":" and ":secret". The client identifier is the Basic
// user-id (RFC 6749 section 2.3.1), and the client tried the header, so section 5.2 requires the 401
// with the challenge, as for unreadable credentials, and the body is not read in its place. A
// request that tried no header and sends no client_id is FindClient's invalid_request instead
// (#437 decision 9).
func BasicCredentialsNamingNoClient() *oauth.ErrorDetail {
	return invalidClientError(basicCredentialsNamingNoClientErrorMsg)
}

// invalidClientError is every invalid_client: an unknown client, a disabled one, a missing or
// wrong secret, a secret presented by a method the client is not registered for, and Basic credentials that cannot be read or name no client. Always 401 with
// BasicChallenge, whether the client used the Authorization header or the form body (#437).
//
// RFC 6749 section 5.2 makes 401 a MAY in general and a MUST, with a challenge, only for a client
// that tried the Authorization header; RFC 9110 section 15.5.2 then requires a challenge on every
// 401. Answering every invalid_client the one way satisfies both and gives a client one shape to
// handle. What it costs: a browser app calling the token endpoint with a mistyped or disabled
// client_id gets a 401 with a Basic challenge, which some browsers answer with their login prompt in
// a same-origin setup.
func invalidClientError(description string) *oauth.ErrorDetail {
	return oauth.NewErrorDetailWithHTTPStatus("invalid_client", description, http.StatusUnauthorized).
		WithWWWAuthenticate(BasicChallenge)
}
