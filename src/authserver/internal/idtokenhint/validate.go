package idtokenhint

import (
	"context"
	"database/sql"
	"log/slog"
	"strings"
	"time"

	"github.com/leodip/goiabada/authserver/internal/encryption"
	"github.com/leodip/goiabada/authserver/internal/issuance"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/oauth"
)

// ClientLookup reads the client named by client_id (for JWE key selection) or by aud.
type ClientLookup interface {
	GetClientByClientIdentifier(ctx context.Context, tx *sql.Tx, clientIdentifier string) (*record.Client, error)
}

// TokenParser parses and signature-validates a signed JWT with optional lifetime validation.
type TokenParser interface {
	DecodeAndValidateTokenString(ctx context.Context, token string, validateLifetime bool) (*oauth.JWTToken, error)
}

// ValidateInput holds the caller's id_token_hint parameters and issuer/time context.
type ValidateInput struct {
	Hint            string
	ClientID        string
	ClientIDPresent bool
	Issuer          string
	Now             time.Time
}

// ValidateDeps holds the narrow dependencies required to validate an id_token_hint.
type ValidateDeps struct {
	Clients     ClientLookup
	TokenParser TokenParser
	DataCipher  *encryption.DataCipher
}

// Validated holds the verified ID token, client, and core claims extracted by Validate.
// Callers apply their own expiry-tolerance and session-ownership rules on top of this result.
type Validated struct {
	Token            *oauth.JWTToken
	Client           *record.Client
	ClientIdentifier string
	Subject          string
	Exp              int64
	SID              string
}

// Rejection describes which validation gate refused the hint and structured attributes for logging.
type Rejection struct {
	Gate  string
	Attrs []any
}

// IsEncrypted reports whether hint has the 5-segment compact JWE shape (dir + A256GCM).
func IsEncrypted(hint string) bool {
	return strings.Count(hint, ".") == 4
}

// DecryptForClient decrypts a JWE-encrypted id_token_hint using the client secret of clientID.
func DecryptForClient(
	ctx context.Context,
	hint string,
	clientID string,
	clients ClientLookup,
	dataCipher *encryption.DataCipher,
) (string, error) {
	client, err := clients.GetClientByClientIdentifier(ctx, nil, clientID)
	if err != nil {
		slog.ErrorContext(ctx, "unable to look up the client an id_token_hint names, so the hint cannot be decrypted",
			"client_identifier", clientID, "error", err)
		return "", errs.Wrap(err, "unable to look up the client named by client_id")
	}
	if client == nil {
		slog.WarnContext(ctx, "client_id names no client, so an id_token_hint cannot be decrypted",
			"client_identifier", clientID)
		return "", errs.New("client_id names no client")
	}
	if dataCipher == nil {
		return "", errs.New("data cipher is not configured")
	}
	clientSecret, err := dataCipher.Decrypt(client.ClientSecretEncrypted)
	if err != nil {
		slog.ErrorContext(ctx, "unable to decrypt the client secret, so an id_token_hint cannot be decrypted",
			"error", err)
		return "", errs.Wrap(err, "unable to decrypt the client secret")
	}
	decryptedToken, err := Decrypt(hint, clientSecret)
	if err != nil {
		slog.WarnContext(ctx, "unable to decrypt the id_token_hint", "error", err)
		return "", errs.Wrap(err, "unable to decrypt the id_token_hint")
	}
	return decryptedToken, nil
}

// Validate runs the shared ID-token-hint gates used by both RP-Initiated Logout and
// authserver account-card launches (#109, #784 decision 12, #1275):
//   - non-empty hint;
//   - JWE decryption via client_id + client secret when 5 compact segments;
//   - signature verification (with lifetime check deferred to callers);
//   - ID Token JOSE header typ (issuance.HasIDTokenHeader) and payload typ (!issuance.IsNotIDTokenTyp);
//   - required sub and integral iat;
//   - iss equals input.Issuer;
//   - single-string aud, matching client_id when input.ClientIDPresent is true;
//   - existing client row for aud;
//   - optional nbf (if present, integral and <= input.Now);
//   - integral exp present (past exp is tolerated so callers apply their own policy).
func Validate(ctx context.Context, input ValidateInput, deps ValidateDeps) (*Validated, *Rejection) {
	hint := input.Hint
	if len(hint) == 0 {
		return nil, &Rejection{
			Gate:  "presence",
			Attrs: []any{"reason", "id_token_hint was supplied with an empty value"},
		}
	}

	if IsEncrypted(hint) {
		if len(input.ClientID) == 0 {
			return nil, &Rejection{
				Gate:  "JWE key selection",
				Attrs: []any{"reason", "an encrypted id_token_hint needs client_id to select the key"},
			}
		}
		decrypted, err := DecryptForClient(ctx, hint, input.ClientID, deps.Clients, deps.DataCipher)
		if err != nil {
			return nil, &Rejection{Gate: "JWE decryption"}
		}
		hint = decrypted
	}

	idToken, err := deps.TokenParser.DecodeAndValidateTokenString(ctx, hint, false)
	if err != nil || idToken == nil {
		return nil, &Rejection{
			Gate:  "parse and signature",
			Attrs: []any{"error", err},
		}
	}

	if typ, _ := idToken.Header["typ"].(string); !issuance.HasIDTokenHeader(idToken.Header) {
		return nil, &Rejection{
			Gate:  "ID-Token shape",
			Attrs: []any{"reason", "the JOSE header typ is not an ID Token's", "header_typ", typ},
		}
	}
	if typ := idToken.StringClaim("typ"); issuance.IsNotIDTokenTyp(typ) {
		return nil, &Rejection{
			Gate:  "ID-Token shape",
			Attrs: []any{"reason", "typ names a token that is not an ID Token", "typ", typ},
		}
	}

	subject := idToken.StringClaim("sub")
	if len(subject) == 0 {
		return nil, &Rejection{
			Gate:  "ID-Token shape",
			Attrs: []any{"reason", "sub is missing or empty"},
		}
	}
	if _, ok := idToken.IntClaim("iat"); !ok {
		return nil, &Rejection{
			Gate:  "ID-Token shape",
			Attrs: []any{"reason", "iat is missing or is not an integral number"},
		}
	}

	hintIssuer := idToken.StringClaim("iss")
	if len(hintIssuer) == 0 {
		return nil, &Rejection{
			Gate:  "iss",
			Attrs: []any{"reason", "iss is missing"},
		}
	}
	if hintIssuer != input.Issuer {
		return nil, &Rejection{
			Gate:  "iss",
			Attrs: []any{"reason", "iss is not this server", "iss", hintIssuer},
		}
	}

	clientIdentifier := idToken.StringClaim("aud")
	if len(clientIdentifier) == 0 {
		return nil, &Rejection{
			Gate:  "aud",
			Attrs: []any{"reason", "aud is missing, or is not a single string"},
		}
	}

	if input.ClientIDPresent && input.ClientID != clientIdentifier {
		return nil, &Rejection{
			Gate: "client_id",
			Attrs: []any{
				"reason", "client_id does not match the aud the hint is signed over",
				"client_identifier", input.ClientID,
				"aud", clientIdentifier,
			},
		}
	}

	client, err := deps.Clients.GetClientByClientIdentifier(ctx, nil, clientIdentifier)
	if err != nil {
		return nil, &Rejection{
			Gate:  "aud",
			Attrs: []any{"reason", "the client lookup failed", "aud", clientIdentifier, "error", err},
		}
	}
	if client == nil {
		return nil, &Rejection{
			Gate:  "aud",
			Attrs: []any{"reason", "aud names no client", "aud", clientIdentifier},
		}
	}

	now := input.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}

	if _, hasNbf := idToken.Claims["nbf"]; hasNbf {
		nbf, ok := idToken.IntClaim("nbf")
		if !ok {
			return nil, &Rejection{
				Gate:  "nbf",
				Attrs: []any{"reason", "nbf is present and is not an integral number"},
			}
		}
		if time.Unix(nbf, 0).After(now) {
			return nil, &Rejection{
				Gate:  "nbf",
				Attrs: []any{"reason", "nbf is in the future"},
			}
		}
	}

	exp, ok := idToken.IntClaim("exp")
	if !ok {
		return nil, &Rejection{
			Gate:  "exp",
			Attrs: []any{"reason", "exp is missing or is not an integral number"},
		}
	}

	return &Validated{
		Token:            idToken,
		Client:           client,
		ClientIdentifier: clientIdentifier,
		Subject:          subject,
		Exp:              exp,
		SID:              idToken.StringClaim("sid"),
	}, nil
}
