package oauthclient

import (
	"context"
	"fmt"
	"net/http"
	"net/url"

	"github.com/leodip/goiabada/adminconsole/internal/sessionkeys"
	"github.com/leodip/goiabada/core/hashutil"
	"github.com/leodip/goiabada/core/oauth"
	"github.com/leodip/goiabada/core/securerandom"
)

// SignInHandshakeCookie is the logical name of the cookie the sign-in's handshake rides in from
// the authorize redirect to the callback: the six values PrepareSignIn mints, sealed by the
// session store under keys of their own. The handshake used to be parked in a fresh browser
// session, which cost the auth server a row for every anonymous request to /admin or /account,
// at no limit; it is a kilobyte or so sealed, written once and read once, and its safety rests on
// the posted state matching it and the code being bound to its verifier, not on where it is kept.
// So the console writes no row until the callback has a signed-in administrator to store (#620).
const SignInHandshakeCookie = "adminconsole-signin"

// handshakeSealer is what PrepareSignIn calls on the session store: seal the handshake and
// build the cookie that carries it.
type handshakeSealer interface {
	SealCookieValues(name string, values map[string]string) (string, error)
	ValuesCookie(name, value string) *http.Cookie
}

// SafeModeParameter is the authorization request's parameter asking for safe mode, which the auth
// server keeps for the sign-in (#816 decision 3).
const SafeModeParameter = "goiabada_safe_mode"

type AuthHelper struct {
	sealer            handshakeSealer
	baseURL           string
	authServerBaseURL string
	safeMode          func(ctx context.Context) bool
}

// NewAuthHelper returns the helper that prepares and sends the console's sign-ins. safeMode is
// whether a request is in safe mode, reqctx.SafeModeFrom in production: every sign-in it prepares
// for such a request asks for safe mode, the ordinary one and a stronger one alike (#816 decision
// 2). It is handed in because reqctx imports this package.
func NewAuthHelper(sealer handshakeSealer, baseURL, authServerBaseURL string, safeMode func(ctx context.Context) bool) *AuthHelper {
	return &AuthHelper{
		sealer:            sealer,
		baseURL:           baseURL,
		authServerBaseURL: authServerBaseURL,
		safeMode:          safeMode,
	}
}

// SignInOptions are the authorize request's optional parameters a sign-in may add. The ordinary
// sign-in, RedirToAuthorize, sends neither; a page that needs a fresh, stronger sign-in than the
// session's, as the Your data page does after the Account API's step-up challenge, asks for one
// (#782 decision 1).
type SignInOptions struct {
	// Prompt is OpenID Connect Core 1.0 section 3.1.2.1's prompt, such as "login", which asks the
	// auth server to authenticate the user again even while their session is live.
	Prompt string
	// ACRValues is section 3.1.2.1's acr_values, the authentication context classes requested,
	// space-separated in order of preference.
	ACRValues string
	// ExpectedSubject is sealed inside the handshake cookie for step-up sign-ins only (#1171
	// decision 5). It is never added to the authorization URL; the callback checks the verified ID
	// token's sub against it and refuses a missing or different subject without altering the
	// console session. Leave empty for ordinary sign-ins.
	ExpectedSubject string
}

// PreparedSignIn is the sealed handshake cookie and authorization endpoint URL for a sign-in
// request, prepared before anything is written to an HTTP response. Browser redirects write
// HandshakeCookie and answer 302 to AuthorizeURL; script-facing responses can write the same
// cookie and return AuthorizeURL in JSON so both share one handshake and URL builder.
type PreparedSignIn struct {
	AuthorizeURL    string
	HandshakeCookie *http.Cookie
}

// PrepareSignIn mints a fresh PKCE verifier, state and nonce, seals the handshake into its
// cookie, and builds the auth server's authorization URL with any options set, without writing to
// an HTTP response. A context in safe mode adds goiabada_safe_mode=true to the URL and
// sessionkeys.SafeMode to the sealed handshake.
func (s *AuthHelper) PrepareSignIn(
	ctx context.Context,
	clientIdentifier string,
	scope string,
	redirectBack string,
	options SignInOptions,
) (PreparedSignIn, error) {
	redirectURI := s.baseURL + "/auth/callback"
	codeVerifier := securerandom.String(120)
	codeChallenge := oauth.GeneratePKCECodeChallenge(codeVerifier)
	state := securerandom.String(16)
	nonce := securerandom.String(16)

	handshake := map[string]string{
		sessionkeys.State:          state,
		sessionkeys.Nonce:          nonce,
		sessionkeys.CodeVerifier:   codeVerifier,
		sessionkeys.RedirectURI:    redirectURI,
		sessionkeys.RedirectBack:   redirectBack,
		sessionkeys.RequestedScope: scope,
	}
	safeMode := s.safeMode != nil && s.safeMode(ctx)
	if safeMode {
		handshake[sessionkeys.SafeMode] = "true"
	}
	if options.ExpectedSubject != "" {
		handshake[sessionkeys.ExpectedSubject] = options.ExpectedSubject
	}
	sealed, err := s.sealer.SealCookieValues(SignInHandshakeCookie, handshake)
	if err != nil {
		return PreparedSignIn{}, err
	}
	cookie := s.sealer.ValuesCookie(SignInHandshakeCookie, sealed)

	values := url.Values{}
	values.Add("client_id", clientIdentifier)
	values.Add("redirect_uri", redirectURI)
	values.Add("response_mode", "form_post")
	values.Add("response_type", "code")
	values.Add("code_challenge_method", "S256")
	values.Add("code_challenge", codeChallenge)
	values.Add("state", state)
	values.Add("nonce", nonceHash(nonce))
	values.Add("scope", scope)
	if options.Prompt != "" {
		values.Add("prompt", options.Prompt)
	}
	if options.ACRValues != "" {
		values.Add("acr_values", options.ACRValues)
	}
	if safeMode {
		values.Add(SafeModeParameter, "true")
	}

	destURL := fmt.Sprintf("%v/auth/authorize?%v", s.authServerBaseURL, values.Encode())

	return PreparedSignIn{
		AuthorizeURL:    destURL,
		HandshakeCookie: cookie,
	}, nil
}

// RedirToAuthorize sends the browser to the auth server's authorize endpoint for an ordinary
// sign-in: no prompt, no acr_values and no max_age, so a live auth server session signs the user in
// without asking again.
func (s *AuthHelper) RedirToAuthorize(
	w http.ResponseWriter,
	r *http.Request,
	clientIdentifier string,
	scope string,
	redirectBack string,
) error {
	return s.RedirToAuthorizeWith(w, r, clientIdentifier, scope, redirectBack, SignInOptions{})
}

// RedirToAuthorizeWith prepares a sign-in with PrepareSignIn and writes the handshake cookie and
// 302 redirect to the auth server's authorize endpoint.
func (s *AuthHelper) RedirToAuthorizeWith(
	w http.ResponseWriter,
	r *http.Request,
	clientIdentifier string,
	scope string,
	redirectBack string,
	options SignInOptions,
) error {
	prepared, err := s.PrepareSignIn(r.Context(), clientIdentifier, scope, redirectBack, options)
	if err != nil {
		return err
	}
	http.SetCookie(w, prepared.HandshakeCookie)
	http.Redirect(w, r, prepared.AuthorizeURL, http.StatusFound)
	return nil
}

// nonceHash is the nonce an authorize request sends and the sign-in's ID token must carry back:
// the SHA-256 of the raw value the handshake keeps, the scheme OIDC Core 15.5.2 describes ("use a
// cryptographic hash of the value as the nonce parameter"). PrepareSignIn sends it and
// DecodeAndValidateSignInResponse compares against it, so the scheme is written once (#427).
func nonceHash(nonce string) string {
	return hashutil.HashString(nonce)
}

// IsAuthorizedToAccessResource reports whether the grant the token response records includes any
// of scopesAnyOf. It reads the response's scope through JWTInfo.HasScope, never the access token,
// which the console carries without decoding (#427). A visitor with no token response has an empty
// grant and is authorized for nothing.
func (s *AuthHelper) IsAuthorizedToAccessResource(jwtInfo JWTInfo, scopesAnyOf []string) bool {
	for _, scope := range scopesAnyOf {
		if jwtInfo.HasScope(scope) {
			return true
		}
	}
	return false
}

func (s *AuthHelper) IsAuthenticated(jwtInfo JWTInfo) bool {
	return jwtInfo.IDToken != nil
}
