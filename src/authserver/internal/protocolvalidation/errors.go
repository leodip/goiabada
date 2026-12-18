package protocolvalidation

import (
	"errors"

	"github.com/leodip/goiabada/core/oauth"
)

// TokenRefusalError carries the row IDs for a scope denial or a deregistered redirect URI.
// UserID is zero for client credentials. The cause retains both the OAuth answer and any
// more specific refusal, such as AdministrativeScopeRefusedError on the password grant.
type TokenRefusalError struct {
	Err      error
	ClientID int64
	UserID   int64
}

func (e *TokenRefusalError) Error() string { return e.Err.Error() }

func (e *TokenRefusalError) Unwrap() error { return e.Err }

// Scope checks can also fail while reading permissions. Pass those faults through unchanged.
func tokenScopeRefusal(err error, clientID, userID int64) error {
	var detail *oauth.ErrorDetail
	if !errors.As(err, &detail) || detail.Code() != "invalid_scope" {
		return err
	}
	return &TokenRefusalError{Err: err, ClientID: clientID, UserID: userID}
}

// The comparison targets the token validator constructs at the point of failure. Only this server
// issues or redeems a grant, so #385 moved it out of core/customerrors and beside the validator
// that produces it; the admin console never names it. ErrUserDisabled stood beside it until #437
// answered a disabled user's code or refresh token with the grant's generic wording, which no
// value can tell apart from the other refusals sharing it, and UserDisabledError replaced it.
var (
	// ErrCodeRedirectURIDeregistered is a comparison target: the token
	// validator constructs this same value when redeeming an authorization code whose own
	// redirect URI is no longer registered on the client, and errors.Is matches it by value
	// through oauth.ErrorDetail.Is.
	// That is what makes the audit decision and the wire message one fact rather than two
	// that can drift (#241 decision 10).
	//
	// The message is legible where every refusal around it is a flat "Code is invalid." Two
	// things pay for that. The check runs below client authentication and PKCE, so whoever
	// reads this has either authenticated as the client or proved possession of the verifier,
	// and it already submitted both the redirect URI and the client identifier, so nothing
	// here is news to them. And the person who needs to read it is an administrator who
	// rotated a callback while a code was outstanding: the generic "Invalid redirect_uri."
	// that a submitted-value mismatch returns also means "you sent one that differs from the
	// code's", so reusing it would leave them unable to tell which of the two happened.
	ErrCodeRedirectURIDeregistered = oauth.NewErrorDetailWithHTTPStatus("invalid_grant",
		"The redirect URI recorded on this authorization code is no longer registered on the client, so the code can no longer be redeemed.", 400)

	// ErrMalformedScope is a comparison target too: the token validator refuses a scope that is not
	// well formed with ValidateSpaceDelimited, whose refusal for scope is this same value, and the
	// token handler leaves it out of the scope denial audit by errors.Is. The refusal comes before
	// the grant authenticates its principal, a user's password or a refresh token, so for a public
	// client its row would record a client_id nothing proved (#905).
	ErrMalformedScope = malformedSpaceDelimited("scope", "invalid_scope")
)
