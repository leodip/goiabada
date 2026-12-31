package protocolvalidation

import (
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/oauth"
)

// AuthCodeReusedError is the sentinel returned by the token validator when an
// authorization-code grant is replayed AND the request authenticated against
// the previously-used code (correct client_id, redirect_uri, client_secret if
// confidential, and matching code_verifier if PKCE was used).
//
// The validator does NOT itself revoke anything; the handler is responsible
// for reading Code and revoking the refresh tokens descended from that code.
//
// It lives beside the validator that constructs it rather than in core/oauth beside ErrorDetail,
// because Code is a persistence model and core/oauth is compiled by the admin console, which has
// no use for a row: carrying the field there republished authserver/internal/record across a
// module boundary for one authserver-only type (#350). ErrorDetail and the sentinels stay where
// they were.
//
// Detail is the *oauth.ErrorDetail to render to the client (invalid_grant,
// "Code is invalid.", 400), and Unwrap exposes it, so render.Renderer.JSONError answers 400 with that
// description whether it is handed this wrapper or the Detail inside it. The handler still passes
// Detail, because it reads Code first and revoking is what it is here to do; the difference is that
// passing the wrapper is no longer a silent 500 (#279).
type AuthCodeReusedError struct {
	Detail *oauth.ErrorDetail
	Code   *record.Code
}

func (e *AuthCodeReusedError) Error() string {
	return e.Detail.Error()
}

// Unwrap puts Detail on the chain, so errors.As reaches the *oauth.ErrorDetail and errors.Is
// reaches the sentinels it equals. Every writer and every classifier in this tree matches with those
// two (#279), and a wrapper that does not unwrap is invisible to both.
func (e *AuthCodeReusedError) Unwrap() error {
	return e.Detail
}
