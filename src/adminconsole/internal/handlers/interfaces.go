package handlers

import (
	"context"
	"net/http"

	"github.com/leodip/goiabada/adminconsole/internal/oauthclient"
	"github.com/leodip/goiabada/core/oauth"
)

type HTTPHelper interface {
	InternalServerError(w http.ResponseWriter, r *http.Request, err error)
	NotFound(w http.ResponseWriter, r *http.Request)
	RenderTemplate(w http.ResponseWriter, r *http.Request, layoutName string, templateName string,
		data map[string]interface{}) error
	JSONError(w http.ResponseWriter, r *http.Request, err error)
	EncodeJSON(w http.ResponseWriter, r *http.Request, data interface{})
}

type AuthHelper interface {
	IsAuthenticated(jwtInfo oauthclient.JWTInfo) bool
}

// TokenParser is the sign-in callback's narrow parser port: validating the incoming sign-in token
// response and re-verifying a session's stored ID token when deciding whether existing session
// drafts belong to the same verified subject.
type TokenParser interface {
	DecodeAndValidateSignInResponse(ctx context.Context, tokenResponse *oauth.TokenResponse, nonce string) (*oauthclient.JWTInfo, error)
	DecodeAndValidateStoredIDToken(ctx context.Context, raw string) (*oauth.JWTToken, error)
}
