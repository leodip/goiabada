package handlers

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/leodip/goiabada/adminconsole/internal/apiclient"
	"github.com/leodip/goiabada/adminconsole/internal/handlers/mocks"
	"github.com/leodip/goiabada/adminconsole/internal/handlertest"
	"github.com/leodip/goiabada/adminconsole/internal/oauthclient"
	"github.com/leodip/goiabada/adminconsole/internal/oauthclient/oauthclienttest"
	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/adminconsole/internal/reqctx"
	"github.com/leodip/goiabada/adminconsole/internal/sessionkeys"
	"github.com/leodip/goiabada/core/abilities"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/logging/logtest"
	"github.com/leodip/goiabada/core/oauth"
	"github.com/leodip/goiabada/core/requestid"
	"github.com/leodip/goiabada/core/sessionstore"
	"github.com/leodip/goiabada/core/sessionstore/sessiontest"
)

// Seam 4 of #427: HandleAuthCallbackPost over HTTP, one row per branch. Everything below the
// handler is real except the code exchange: the session store is the production ServerSideStore
// over an in-memory backend, so "nothing was written" is counted at the backend and "the
// identifier rotated" is read back through the store's own Get with the cookies a browser would
// hold; the handshake is sealed into its cookie by that store, as RedirToAuthorize seals it (#620);
// and the parser is the production JWKSTokenParser verifying real RS256 tokens, so a token row
// proves the refusal the parser owes reaches the page, not merely that a stubbed error propagates.

const (
	callbackKid            = "callback-kid"
	callbackState          = "the-state"
	callbackCode           = "the-code"
	callbackRawNonce       = "the-raw-nonce"
	callbackVerifier       = "the-code-verifier"
	callbackRedirectURI    = "https://adminconsole.example/auth/callback"
	callbackRedirectBack   = "https://adminconsole.example/admin/clients"
	callbackRequestedScope = "openid profile authserver:manage"
	callbackGrantedScope   = "openid authserver:manage"
	callbackRequestID      = "req-callback"
)

// armableBackend is the in-memory backend with a Load and a Create that can be made to fail once
// the browser's state has been seeded, which is how a session that cannot be read and a rotation
// that cannot write its new row are reached. It counts the rows created, which is what a sign-in
// is measured in: one, the signed-in administrator's, and none for a refusal (#620).
type armableBackend struct {
	*sessiontest.MemoryBackend
	failLoad   bool
	failCreate bool
	creates    int
}

func (b *armableBackend) Load(ctx context.Context, id string) (*sessionstore.Record, error) {
	if b.failLoad {
		return nil, errs.New("the backend refused the read")
	}
	return b.MemoryBackend.Load(ctx, id)
}

func (b *armableBackend) Create(ctx context.Context, id string, data []byte, authenticated bool) (time.Time, error) {
	if b.failCreate {
		return time.Time{}, errs.New("the backend refused the write")
	}
	b.creates++
	return b.MemoryBackend.Create(ctx, id, data, authenticated)
}

// recordingExchanger answers the configured response or error, and records the call. The token
// URL, the client id and the secret are not among what it records: they are the token client's,
// fixed when it was built, and the callback names none of them (#441).
type recordingExchanger struct {
	response *oauth.TokenResponse
	err      error

	called                          bool
	code, redirectURI, codeVerifier string
	requestID                       string
}

func (e *recordingExchanger) ExchangeCode(ctx context.Context, code, redirectURI,
	codeVerifier string) (*oauth.TokenResponse, error) {
	e.called = true
	e.code, e.redirectURI, e.codeVerifier = code, redirectURI, codeVerifier
	e.requestID = requestid.FromContext(ctx)
	return e.response, e.err
}

// recordingProfiles is the Account API's profile read the callback copies the page language from:
// it answers the configured page language or error, and records the access token it was sent.
type recordingProfiles struct {
	pageLanguage string
	err          error

	called      bool
	accessToken string
}

func (p *recordingProfiles) GetAccountProfile(_ context.Context, accessToken string) (*api.UserResponse, error) {
	p.called = true
	p.accessToken = accessToken
	if p.err != nil {
		return nil, p.err
	}
	return &api.UserResponse{ID: 7, Locale: "de", PageLanguage: p.pageLanguage}, nil
}

type callbackHarness struct {
	t          *testing.T
	backend    *armableBackend
	store      *sessionstore.ServerSideStore
	parser     *oauthclient.JWKSTokenParser
	httpHelper *handlersmocks.HTTPHelper
	logs       *logtest.SlogCapture
	profiles   *recordingProfiles
	pageAccess *render.PageAccess
	baseURL    string
}

func newCallbackHarness(t *testing.T) *callbackHarness {
	t.Helper()
	sessionkeys.RegisterStoredTokenResponse()

	backend := &armableBackend{MemoryBackend: sessiontest.NewMemoryBackend()}
	store, err := sessionstore.NewServerSideStore(backend, sessionkeys.JWT, false, sessionstore.BrowserSessionCookie,
		sessionstore.KeyPair{
			AuthenticationKey: []byte("12345678901234567890123456789012"),
			EncryptionKey:     []byte("abcdefghijklmnopqrstuvwxyz123456"),
		}, nil)
	require.NoError(t, err)

	signing, _ := oauthclienttest.Keys(t)
	jwks, _ := oauthclienttest.NewJWKSServer(t, oauthclienttest.JWKFromPublicKey(callbackKid, &signing.PublicKey))
	parser := oauthclient.NewJWKSTokenParser(jwks.URL, jwks.Client(), nil, oauthclienttest.ClientID,
		oauthclienttest.StaticIssuer(oauthclienttest.Issuer))

	pageAccess := render.NewPageAccess(map[string][]abilities.Ability{
		"/admin/clients":                       {abilities.ClientsRead},
		"/admin/users":                         {abilities.UsersFind},
		"/admin/users/{userId}/authentication": {abilities.UsersFind},
		"/admin/settings/keys":                 {abilities.KeysRead},
	})

	return &callbackHarness{
		t:          t,
		backend:    backend,
		store:      store,
		parser:     parser,
		httpHelper: handlersmocks.NewHTTPHelper(t),
		logs:       logtest.CaptureSlog(t),
		profiles:   &recordingProfiles{},
		pageAccess: pageAccess,
		baseURL:    "https://adminconsole.example",
	}
}

// handshake is the six values RedirToAuthorize seals, as it seals them.
func handshake() map[string]string {
	return map[string]string{
		sessionkeys.State:          callbackState,
		sessionkeys.CodeVerifier:   callbackVerifier,
		sessionkeys.RedirectURI:    callbackRedirectURI,
		sessionkeys.Nonce:          callbackRawNonce,
		sessionkeys.RedirectBack:   callbackRedirectBack,
		sessionkeys.RequestedScope: callbackRequestedScope,
	}
}

// handshakeCookie seals values into the cookie RedirToAuthorize sets.
func (h *callbackHarness) handshakeCookie(values map[string]string) *http.Cookie {
	h.t.Helper()
	sealed, err := h.store.SealCookieValues(oauthclient.SignInHandshakeCookie, values)
	require.NoError(h.t, err)
	return h.store.ValuesCookie(oauthclient.SignInHandshakeCookie, sealed)
}

// seedSession stores values as a browser's session, as one planted before the sign-in would be,
// and returns the cookie that names it. The row it writes is not counted against the callback.
func (h *callbackHarness) seedSession(values map[string]any) *http.Cookie {
	h.t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	sess, err := h.store.Get(req, builtin.AdminConsoleSessionName)
	require.NoError(h.t, err)
	for k, v := range values {
		sess.Values[k] = v
	}
	w := httptest.NewRecorder()
	require.NoError(h.t, h.store.Save(req, w, sess))
	cookies := w.Result().Cookies()
	require.Len(h.t, cookies, 1)
	h.backend.creates = 0
	return cookies[0]
}

// assertHandshakeRemoved asserts the answer's cookies: the handshake's removal when removed, which
// is never when the browser brought none, nothing for it when not, and the new session's cookie
// beside it when wantSession.
func (h *callbackHarness) assertHandshakeRemoved(w *httptest.ResponseRecorder, removed, wantSession bool) []*http.Cookie {
	h.t.Helper()
	handshakeName := h.store.CookieName(oauthclient.SignInHandshakeCookie)
	var removals, others []*http.Cookie
	for _, c := range w.Result().Cookies() {
		if c.Name == handshakeName {
			removals = append(removals, c)
		} else {
			others = append(others, c)
		}
	}
	if removed {
		require.Len(h.t, removals, 1, "the handshake is removed")
		assert.Equal(h.t, -1, removals[0].MaxAge)
		assert.Empty(h.t, removals[0].Value)
	} else {
		assert.Empty(h.t, removals, "the handshake is left as the browser holds it")
	}
	if wantSession {
		require.Len(h.t, others, 1, "the signed-in session's cookie")
	} else {
		assert.Empty(h.t, others, "no session cookie")
	}
	return others
}

// readBack loads the session the cookies name, through the store's own Get, as the browser's next
// request would.
func (h *callbackHarness) readBack(cookies []*http.Cookie) *sessionstore.Session {
	h.t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	for _, c := range cookies {
		req.AddCookie(c)
	}
	sess, err := h.store.Get(req, builtin.AdminConsoleSessionName)
	require.NoError(h.t, err)
	return sess
}

// serve posts form to the callback with cookies, behind requestid.Middleware as in production.
func (h *callbackHarness) serve(exchanger codeExchanger, cookies []*http.Cookie, form url.Values) *httptest.ResponseRecorder {
	h.t.Helper()
	req := handlertest.Request(http.MethodPost, "/auth/callback", handlertest.WithForm(form))
	req.Header.Set("X-Request-Id", callbackRequestID)
	for _, c := range cookies {
		req.AddCookie(c)
	}
	w := httptest.NewRecorder()
	requestid.Middleware(HandleAuthCallbackPost(h.httpHelper, h.store, h.parser, exchanger, h.profiles, h.pageAccess, h.baseURL)).ServeHTTP(w, req)
	return w
}

// idToken signs an ID token carrying the nonce this sign-in sent, with edit applied to its claims.
func (h *callbackHarness) idToken(edit func(jwt.MapClaims)) string {
	h.t.Helper()
	claims := oauthclienttest.ValidClaims()
	sent := sha256.Sum256([]byte(callbackRawNonce))
	claims["nonce"] = hex.EncodeToString(sent[:])
	if edit != nil {
		edit(claims)
	}
	signing, _ := oauthclienttest.Keys(h.t)
	return oauthclienttest.SignRS256(h.t, signing, callbackKid, claims)
}

// tokenResponse is what a successful exchange answers, with the granted scope named.
func (h *callbackHarness) tokenResponse() *oauth.TokenResponse {
	return &oauth.TokenResponse{
		AccessToken:  "the-access-token",
		IDToken:      h.idToken(nil),
		TokenType:    "Bearer",
		ExpiresIn:    300,
		RefreshToken: "the-refresh-token",
		Scope:        callbackGrantedScope,
	}
}

func callbackForm() url.Values {
	return url.Values{"state": {callbackState}, "code": {callbackCode}}
}

// assertRefused asserts the page a refusal rendered, the one record it logged, and that it wrote
// nothing: no row, and no cookie in the answer but the handshake's removal when removed.
func (h *callbackHarness) assertRefused(w *httptest.ResponseRecorder, removed bool,
	want signInRefusal, wantLevel slog.Level) map[string]interface{} {
	h.t.Helper()

	bind := handlertest.Bind(h.t, h.httpHelper)
	assert.Equal(h.t, want.status, bind["_httpStatus"])
	assert.Equal(h.t, want.titleKey, bind["titleKey"])
	assert.Equal(h.t, want.messageKey, bind["messageKey"])
	serverFault := want.status == http.StatusInternalServerError
	assert.Equal(h.t, serverFault, bind["serverFault"], "the request id and log line on a 500, the start-again link on a 400")
	assert.Equal(h.t, callbackRequestID, bind["requestId"])
	assert.Equal(h.t, want.showsRequestID, bind["showRequestId"])

	records := h.logs.Records()
	require.NotEmpty(h.t, records)
	last := records[len(records)-1]
	assert.Equal(h.t, wantLevel, last.Level, "Warn for what came from the browser, Error for what the auth server answered")
	if serverFault {
		assert.Equal(h.t, "unable to complete the sign-in", last.Message)
	} else {
		assert.Equal(h.t, "sign-in refused", last.Message)
	}
	assert.NotNil(h.t, last.Attrs["error"], "the exact cause is logged")
	if !serverFault {
		for _, r := range records {
			assert.NotEqualf(h.t, slog.LevelError, r.Level, "no Error record for a browser-side refusal: %s", r.Message)
		}
	}

	h.assertHandshakeRemoved(w, removed, false)
	assert.Zero(h.t, h.backend.creates, "a refusal writes no row")
	assert.False(h.t, h.profiles.called, "a refused sign-in reads no profile")
	return bind
}

// A handshake value that is absent or empty is refused before the code is spent, whichever of
// the six it is. The nonce row is the one #412 found: a session with no nonce used to skip the
// nonce check and sign the administrator in (#427 decision 5).
func TestHandleAuthCallbackPost_RefusesAMalformedHandshakeBeforeTheExchange(t *testing.T) {
	malformations := []struct {
		name  string
		apply func(values map[string]string, key string)
	}{
		{"missing", func(values map[string]string, key string) { delete(values, key) }},
		{"empty", func(values map[string]string, key string) { values[key] = "" }},
	}

	for _, key := range signInHandshakeKeys {
		for _, m := range malformations {
			t.Run(fmt.Sprintf("%s %s", key, m.name), func(t *testing.T) {
				h := newCallbackHarness(t)
				handlertest.RefuseInternalServerError(t, h.httpHelper)
				handlertest.ExpectRender(h.httpHelper, "/layouts/no_menu_layout.html", "/sign_in_error.html").Once()

				seeded := handshake()
				m.apply(seeded, key)
				exchanger := &recordingExchanger{response: h.tokenResponse()}

				w := h.serve(exchanger, []*http.Cookie{h.handshakeCookie(seeded)}, callbackForm())

				h.assertRefused(w, true, refusalSession, slog.LevelWarn)
				assert.False(t, exchanger.called, "refused before the code is spent")
			})
		}
	}
}

// The refusals decided from the browser's request and handshake alone, before the exchange.
func TestHandleAuthCallbackPost_RefusesFromTheRequestBeforeTheExchange(t *testing.T) {
	testCases := []struct {
		name string
		// cookies builds what the browser brings; nil brings the whole handshake.
		cookies func(h *callbackHarness) []*http.Cookie
		// brought is whether cookies brings a handshake cookie, which the answer removes unless
		// keepsHandshake.
		brought bool
		// keepsHandshake is a posted state absent or another, which leaves the handshake: it may be
		// a newer sign-in's, which would still finish.
		keepsHandshake  bool
		form            url.Values
		want            signInRefusal
		wantCode        string
		wantDescription string
	}{
		{
			// Decision 11: the browser brought no handshake back, which has causes worth naming.
			// A cross-site post brings none either, and is answered with no removal, so another
			// site cannot end a sign-in in flight.
			name:    "no handshake cookie",
			cookies: func(*callbackHarness) []*http.Cookie { return []*http.Cookie{} },
			form:    callbackForm(),
			want:    refusalNoSession,
		},
		{
			name: "a handshake cookie that does not open",
			cookies: func(h *callbackHarness) []*http.Cookie {
				return []*http.Cookie{{Name: h.store.CookieName(oauthclient.SignInHandshakeCookie), Value: "garbage"}}
			},
			brought: true,
			form:    callbackForm(),
			want:    refusalNoSession,
		},
		{
			name: "a tampered handshake cookie",
			cookies: func(h *callbackHarness) []*http.Cookie {
				c := h.handshakeCookie(handshake())
				// One base64url character inside the ciphertext, swapped for another, so the
				// value still decodes and only the AEAD tag refuses it.
				b := []byte(c.Value)
				if b[len(b)/2] == 'A' {
					b[len(b)/2] = 'B'
				} else {
					b[len(b)/2] = 'A'
				}
				c.Value = string(b)
				return []*http.Cookie{c}
			},
			brought: true,
			form:    callbackForm(),
			want:    refusalNoSession,
		},
		{
			// The session cookie is sealed by the same store, so this row is the one that shows
			// a session identifier is never read as a handshake.
			name: "a session cookie value presented as the handshake",
			cookies: func(h *callbackHarness) []*http.Cookie {
				session := h.seedSession(map[string]any{})
				return []*http.Cookie{{Name: h.store.CookieName(oauthclient.SignInHandshakeCookie), Value: session.Value}}
			},
			brought: true,
			form:    callbackForm(),
			want:    refusalNoSession,
		},
		{
			// The handshake used to live in the session, so a sign-in started before #620 comes
			// back with a session holding it and no handshake cookie.
			name: "a handshake in the session rather than its cookie",
			cookies: func(h *callbackHarness) []*http.Cookie {
				values := map[string]any{}
				for k, v := range handshake() {
					values[k] = v
				}
				return []*http.Cookie{h.seedSession(values)}
			},
			form: callbackForm(),
			want: refusalNoSession,
		},
		{
			name:           "the posted state is another",
			form:           url.Values{"state": {"another-state"}, "code": {callbackCode}},
			want:           refusalSession,
			keepsHandshake: true,
		},
		{
			name:           "no posted state",
			form:           url.Values{"code": {callbackCode}},
			want:           refusalSession,
			keepsHandshake: true,
		},
		{
			name: "neither a code nor an error",
			form: url.Values{"state": {callbackState}},
			want: refusalSession,
		},
		{
			name: "the auth server posted an error with a description",
			form: url.Values{"state": {callbackState}, "error": {"access_denied"},
				"error_description": {"The user is disabled."}},
			want: signInRefusal{http.StatusBadRequest,
				"adminconsole.sign_in_error.refused.title", "adminconsole.sign_in_error.refused.body_description", false},
			wantCode:        "access_denied",
			wantDescription: "The user is disabled.",
		},
		{
			name: "the auth server posted an error with no description",
			form: url.Values{"state": {callbackState}, "error": {"access_denied"}},
			want: signInRefusal{http.StatusBadRequest,
				"adminconsole.sign_in_error.refused.title", "adminconsole.sign_in_error.refused.body_code", false},
			wantCode: "access_denied",
		},
		{
			// RFC 6749 Appendix A.8 has no '"' or line feed in an error_description; both
			// reach the page and the log conformed.
			name: "the posted error and description are conformed",
			form: url.Values{"state": {callbackState}, "error": {"bad\"code"},
				"error_description": {"line one\nline \"two\""}},
			want: signInRefusal{http.StatusBadRequest,
				"adminconsole.sign_in_error.refused.title", "adminconsole.sign_in_error.refused.body_description", false},
			wantCode:        "bad?code",
			wantDescription: "line one?line ?two?",
		},
		{
			// The posted error is read only once the state has matched, so one planted by a
			// cross-site post to this CSRF-exempt route is never shown.
			name: "an error the state does not vouch for is not shown",
			form: url.Values{"state": {"another-state"}, "error": {"access_denied"},
				"error_description": {"Planted text."}},
			want:           refusalSession,
			keepsHandshake: true,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			h := newCallbackHarness(t)
			handlertest.RefuseInternalServerError(t, h.httpHelper)
			handlertest.ExpectRender(h.httpHelper, "/layouts/no_menu_layout.html", "/sign_in_error.html").Once()

			cookies := []*http.Cookie{h.handshakeCookie(handshake())}
			brought := true
			if tc.cookies != nil {
				cookies = tc.cookies(h)
				brought = tc.brought
			}
			exchanger := &recordingExchanger{response: h.tokenResponse()}

			w := h.serve(exchanger, cookies, tc.form)

			bind := h.assertRefused(w, brought && !tc.keepsHandshake, tc.want, slog.LevelWarn)
			assert.False(t, exchanger.called, "refused before the code is spent")
			assert.Equal(t, tc.wantCode, bind["code"])
			assert.Equal(t, tc.wantDescription, bind["description"])
		})
	}
}

// The refusals of what the auth server answered, after the code is spent: 500 at Error, and the
// token rows through the real parser. They share one message on purpose (decision 10). A code it no
// longer accepts is the exception: 400 at Warn, with the page that says to start again.
func TestHandleAuthCallbackPost_RefusesWhatTheAuthServerAnswered(t *testing.T) {
	testCases := []struct {
		name     string
		exchange func(h *callbackHarness) (*oauth.TokenResponse, error)
		want     signInRefusal
	}{
		{
			name: "the code is no longer good",
			exchange: func(*callbackHarness) (*oauth.TokenResponse, error) {
				return nil, errs.WithStack(&oauthclient.TokenEndpointError{StatusCode: http.StatusBadRequest,
					ErrorCode: "invalid_grant", ErrorDescription: "Code is invalid."})
			},
			want: refusalCode,
		},
		{
			name: "a proxy's fault that says invalid_grant",
			exchange: func(*callbackHarness) (*oauth.TokenResponse, error) {
				return nil, errs.WithStack(&oauthclient.TokenEndpointError{StatusCode: http.StatusBadGateway, ErrorCode: "invalid_grant"})
			},
			want: refusalExchange,
		},
		{
			name: "the client is refused",
			exchange: func(*callbackHarness) (*oauth.TokenResponse, error) {
				return nil, errs.WithStack(&oauthclient.TokenEndpointError{StatusCode: http.StatusUnauthorized, ErrorCode: "invalid_client"})
			},
			want: refusalExchange,
		},
		{
			name: "the exchange fails",
			exchange: func(*callbackHarness) (*oauth.TokenResponse, error) {
				return nil, errs.New("the auth server refused the code")
			},
			want: refusalExchange,
		},
		{
			name: "no id token",
			exchange: func(h *callbackHarness) (*oauth.TokenResponse, error) {
				r := h.tokenResponse()
				r.IDToken = ""
				return r, nil
			},
			want: refusalUnverified,
		},
		{
			name: "no access token",
			exchange: func(h *callbackHarness) (*oauth.TokenResponse, error) {
				r := h.tokenResponse()
				r.AccessToken = ""
				return r, nil
			},
			want: refusalUnverified,
		},
		{
			name: "an id token from another issuer",
			exchange: func(h *callbackHarness) (*oauth.TokenResponse, error) {
				r := h.tokenResponse()
				r.IDToken = h.idToken(func(c jwt.MapClaims) { c["iss"] = "https://another-issuer.example" })
				return r, nil
			},
			want: refusalUnverified,
		},
		{
			name: "an id token for another audience",
			exchange: func(h *callbackHarness) (*oauth.TokenResponse, error) {
				r := h.tokenResponse()
				r.IDToken = h.idToken(func(c jwt.MapClaims) { c["aud"] = "another-client" })
				return r, nil
			},
			want: refusalUnverified,
		},
		{
			name: "an id token with no nonce",
			exchange: func(h *callbackHarness) (*oauth.TokenResponse, error) {
				r := h.tokenResponse()
				r.IDToken = h.idToken(func(c jwt.MapClaims) { delete(c, "nonce") })
				return r, nil
			},
			want: refusalUnverified,
		},
		{
			name: "an id token with another sign-in's nonce",
			exchange: func(h *callbackHarness) (*oauth.TokenResponse, error) {
				r := h.tokenResponse()
				other := sha256.Sum256([]byte("another-raw-nonce"))
				r.IDToken = h.idToken(func(c jwt.MapClaims) { c["nonce"] = hex.EncodeToString(other[:]) })
				return r, nil
			},
			want: refusalUnverified,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			h := newCallbackHarness(t)
			handlertest.RefuseInternalServerError(t, h.httpHelper)
			handlertest.ExpectRender(h.httpHelper, "/layouts/no_menu_layout.html", "/sign_in_error.html").Once()

			response, err := tc.exchange(h)
			exchanger := &recordingExchanger{response: response, err: err}

			w := h.serve(exchanger, []*http.Cookie{h.handshakeCookie(handshake())}, callbackForm())

			level := slog.LevelError
			if tc.want.status == http.StatusBadRequest {
				level = slog.LevelWarn
			}
			bind := h.assertRefused(w, true, tc.want, level)
			assert.True(t, exchanger.called)
			assert.Equal(t, tc.want.status == http.StatusBadRequest, bind["showRequestId"], "beside Start again when the code was refused")
			assert.Empty(t, bind["code"])
			assert.Empty(t, bind["description"])
		})
	}
}

// A session store that cannot be read answers the generic 500 page, as it did, before the code is
// spent and without writing anything. The browser brings a session for the store to read, since
// one that brings none is never read at all.
func TestHandleAuthCallbackPost_ASessionThatCannotBeRead(t *testing.T) {
	h := newCallbackHarness(t)
	h.httpHelper.On("InternalServerError", mock.Anything, mock.Anything, mock.Anything).Return().Once()

	seeded := map[string]any{"a-value": "the browser had"}
	session := h.seedSession(seeded)
	h.backend.failLoad = true
	exchanger := &recordingExchanger{}

	w := h.serve(exchanger, []*http.Cookie{session, h.handshakeCookie(handshake())}, callbackForm())

	assert.False(t, exchanger.called)
	h.assertHandshakeRemoved(w, true, false)
	assert.Zero(t, h.backend.creates)
	h.backend.failLoad = false
	readBack := h.readBack([]*http.Cookie{session})
	assert.False(t, readBack.IsNew)
	assert.Equal(t, seeded, readBack.Values)
}

// A rotation that cannot write the new row answers the generic 500 page and stores nothing:
// Regenerate writes nothing and sets no cookie until every step has succeeded.
func TestHandleAuthCallbackPost_ARotationThatFails(t *testing.T) {
	h := newCallbackHarness(t)
	h.httpHelper.On("InternalServerError", mock.Anything, mock.Anything, mock.Anything).Return().Once()

	h.backend.failCreate = true
	exchanger := &recordingExchanger{response: h.tokenResponse()}

	w := h.serve(exchanger, []*http.Cookie{h.handshakeCookie(handshake())}, callbackForm())

	assert.True(t, exchanger.called)
	h.assertHandshakeRemoved(w, true, false)
	assert.Zero(t, h.backend.creates)
}

// assertSignedIn asserts what a completed sign-in stores: the token response with the effective
// grant, the access token's expiry recorded from expires_in, the page language copy (Automatic
// unless a row says otherwise), and none of the six handshake values.
func assertSignedIn(t *testing.T, sess *sessionstore.Session, want oauth.TokenResponse, before, after time.Time) {
	t.Helper()
	assertSignedInWithPageLanguage(t, sess, want, before, after, "")
}

func assertSignedInWithPageLanguage(t *testing.T, sess *sessionstore.Session, want oauth.TokenResponse,
	before, after time.Time, wantPageLanguage string) {
	t.Helper()
	require.False(t, sess.IsNew, "a session is stored")
	stored, ok := sess.Values[sessionkeys.JWT].(sessionkeys.StoredTokenResponse)
	require.True(t, ok, "the token response is stored")
	assert.Equal(t, want, stored.TokenResponse())

	// HandleAuthCallbackPost is a route-table handler function that stamps JWTExpiresAt from
	// time.Now().Unix() (wall-clock seconds, monotonic reading dropped). Allow a one-minute
	// tolerance either side of before/after so a backward wall-clock step up to a minute does
	// not fail the test while expiry errors over a minute still do (#872).
	const wallClockTolerance = time.Minute
	expiresAt, ok := sess.Values[sessionkeys.JWTExpiresAt].(int64)
	require.True(t, ok, "the expiry is stored as int64 Unix seconds")
	assert.GreaterOrEqual(t, expiresAt, before.Add(-wallClockTolerance).Unix()+want.ExpiresIn)
	assert.LessOrEqual(t, expiresAt, after.Add(wallClockTolerance).Unix()+want.ExpiresIn)

	for _, key := range signInHandshakeKeys {
		assert.NotContainsf(t, sess.Values, key, "the handshake's %s is deleted", key)
	}
	assert.Equal(t, wantPageLanguage, sess.Values[sessionkeys.PageLanguage], "the page language copy")
	assert.Len(t, sess.Values, 3, "the token response, its expiry and the page language, and nothing else")
}

// A sign-in that passes every check is stored in one row, the console's first for this browser,
// and the handshake cookie is removed (#620). A browser that brought a session, planted before
// the sign-in, has it stored under a new identifier, and the identifier it brought reads back as
// nothing: this is the rotation #266 requires at the console's one privilege transition, observed
// through the store rather than lexically.
func TestHandleAuthCallbackPost_SignsInAndRotatesTheIdentifier(t *testing.T) {
	staleHandshake := map[string]any{}
	for k, v := range handshake() {
		staleHandshake[k] = v
	}
	testCases := []struct {
		name      string
		scope     string
		wantScope string
		// planted is the session the browser brings beside the handshake, nil for none.
		planted map[string]any
	}{
		{"the response names its grant", callbackGrantedScope, callbackGrantedScope, nil},
		// RFC 6749 section 3.3: an omitted scope means the grant is the request.
		{"the response names no scope", "", callbackRequestedScope, nil},
		{"over a session planted before the sign-in", callbackGrantedScope, callbackGrantedScope, map[string]any{}},
		// A session written before #620 can still hold a handshake of its own; it is not
		// carried into the signed-in session.
		{"over a session holding a handshake of its own", callbackGrantedScope, callbackGrantedScope, staleHandshake},
		// A session holding pending Account launch keys must clear them across a new sign-in (#1277).
		{"over a session holding pending account launch keys", callbackGrantedScope, callbackGrantedScope, map[string]any{
			sessionkeys.AccountLaunchState:    "launch-nonce",
			sessionkeys.AccountLaunchCard:     "profile",
			sessionkeys.AccountLaunchReturnTo: "/admin/users/7/profile",
		}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			h := newCallbackHarness(t)
			handlertest.RefuseInternalServerError(t, h.httpHelper)

			cookies := []*http.Cookie{h.handshakeCookie(handshake())}
			var planted *http.Cookie
			if tc.planted != nil {
				planted = h.seedSession(tc.planted)
				cookies = append(cookies, planted)
			}
			response := h.tokenResponse()
			response.Scope = tc.scope
			exchanger := &recordingExchanger{response: response}

			before := time.Now()
			w := h.serve(exchanger, cookies, callbackForm())
			after := time.Now()

			require.Equal(t, http.StatusFound, w.Code)
			assert.Equal(t, callbackRedirectBack, w.Header().Get("Location"))

			assert.True(t, exchanger.called)
			assert.Equal(t, callbackCode, exchanger.code)
			assert.Equal(t, callbackRedirectURI, exchanger.redirectURI)
			assert.Equal(t, callbackVerifier, exchanger.codeVerifier)
			assert.Equal(t, callbackRequestID, exchanger.requestID,
				"the exchange is handed the request's context, so its records carry the request id")

			want := *response
			want.Scope = tc.wantScope
			newCookies := h.assertHandshakeRemoved(w, true, true)
			assert.Equal(t, 1, h.backend.creates, "one row, the signed-in administrator's")
			signedInSess := h.readBack(newCookies)
			assertSignedIn(t, signedInSess, want, before, after)
			assert.NotContains(t, signedInSess.Values, sessionkeys.AccountLaunchState)
			assert.NotContains(t, signedInSess.Values, sessionkeys.AccountLaunchCard)
			assert.NotContains(t, signedInSess.Values, sessionkeys.AccountLaunchReturnTo)

			if planted != nil {
				assert.True(t, h.readBack([]*http.Cookie{planted}).IsNew,
					"the identifier the browser brought names nothing any more")
			}
		})
	}
}

// Two tabs signing in at once share the browser's one handshake cookie: tab B's redirect
// overwrites tab A's. Tab A's callback, arriving first, is refused for the mismatch and leaves the
// cookie, so tab B's callback still signs in, in the one row a sign-in writes. Played through the
// real AuthHelper and a cookie jar, as the browser would hold the cookie (#620).
func TestHandleAuthCallbackPost_ARefusedTabLeavesAnotherTabsSignIn(t *testing.T) {
	h := newCallbackHarness(t)
	handlertest.RefuseInternalServerError(t, h.httpHelper)
	handlertest.ExpectRender(h.httpHelper, "/layouts/no_menu_layout.html", "/sign_in_error.html").Once()

	console, err := url.Parse("http://console.example")
	require.NoError(t, err)
	h.baseURL = console.String()
	jar, err := cookiejar.New(nil)
	require.NoError(t, err)
	helper := oauthclient.NewAuthHelper(h.store, console.String(), "http://auth.example", reqctx.SafeModeFrom)

	// startSignIn runs RedirToAuthorize into the jar and returns the state it sent.
	startSignIn := func(redirectBack string) string {
		w := httptest.NewRecorder()
		require.NoError(t, helper.RedirToAuthorize(w, httptest.NewRequest(http.MethodGet, "/admin", nil),
			builtin.AdminConsoleClientIdentifier, callbackRequestedScope, redirectBack))
		jar.SetCookies(console, w.Result().Cookies())
		location, parseErr := url.Parse(w.Header().Get("Location"))
		require.NoError(t, parseErr)
		return location.Query().Get("state")
	}
	stateA := startSignIn(console.String() + "/admin/clients")
	stateB := startSignIn(console.String() + "/admin/users")
	require.NotEqual(t, stateA, stateB)

	handshakeB, err := h.store.OpenCookieValues(oauthclient.SignInHandshakeCookie, jar.Cookies(console)[0].Value)
	require.NoError(t, err)
	sentB := sha256.Sum256([]byte(handshakeB[sessionkeys.Nonce]))
	response := h.tokenResponse()
	response.IDToken = h.idToken(func(c jwt.MapClaims) { c["nonce"] = hex.EncodeToString(sentB[:]) })
	exchanger := &recordingExchanger{response: response}

	wA := h.serve(exchanger, jar.Cookies(console), url.Values{"state": {stateA}, "code": {"tab-a-code"}})
	jar.SetCookies(console, wA.Result().Cookies())
	h.assertRefused(wA, false, refusalSession, slog.LevelWarn)
	assert.False(t, exchanger.called, "tab A's code is not spent")

	wB := h.serve(exchanger, jar.Cookies(console), url.Values{"state": {stateB}, "code": {"tab-b-code"}})

	require.Equal(t, http.StatusFound, wB.Code)
	assert.Equal(t, console.String()+"/admin/users", wB.Header().Get("Location"))
	assert.Equal(t, "tab-b-code", exchanger.code)
	assert.Equal(t, handshakeB[sessionkeys.CodeVerifier], exchanger.codeVerifier)
	h.assertHandshakeRemoved(wB, true, true)
	assert.Equal(t, 1, h.backend.creates, "one row, tab B's signed-in administrator's")
}

// The sign-in copies the user's page language into the new session from the Account API, read with
// the access token the sign-in has just been granted, so the console's first page after it is drawn
// in the user's choice, whatever ?ui_locales or the browser ask for; the ID token's locale claim
// ("de" on the profile here, Language and region) plays no part (#631 decision 7).
func TestHandleAuthCallbackPost_CopiesThePageLanguageIntoTheSession(t *testing.T) {
	h := newCallbackHarness(t)
	handlertest.RefuseInternalServerError(t, h.httpHelper)
	h.profiles.pageLanguage = "pt-BR"
	response := h.tokenResponse()
	exchanger := &recordingExchanger{response: response}

	before := time.Now()
	w := h.serve(exchanger, []*http.Cookie{h.handshakeCookie(handshake())}, callbackForm())
	after := time.Now()

	require.Equal(t, http.StatusFound, w.Code)
	assert.Equal(t, callbackRedirectBack, w.Header().Get("Location"))
	assert.True(t, h.profiles.called)
	assert.Equal(t, "the-access-token", h.profiles.accessToken)
	assertSignedInWithPageLanguage(t, h.readBack(h.assertHandshakeRemoved(w, true, true)),
		*response, before, after, "pt-BR")
}

// A profile read that fails, as for a user whose account permission was removed, does not fail the
// sign-in: the session is stored on Automatic, and the failure is logged at Warn (#631 decision 7).
func TestHandleAuthCallbackPost_AFailedProfileReadSignsInOnAutomatic(t *testing.T) {
	h := newCallbackHarness(t)
	handlertest.RefuseInternalServerError(t, h.httpHelper)
	h.profiles.err = &apiclient.APIError{Code: "FORBIDDEN", Message: "Forbidden", StatusCode: http.StatusForbidden}
	response := h.tokenResponse()
	exchanger := &recordingExchanger{response: response}

	before := time.Now()
	w := h.serve(exchanger, []*http.Cookie{h.handshakeCookie(handshake())}, callbackForm())
	after := time.Now()

	require.Equal(t, http.StatusFound, w.Code)
	assert.Equal(t, callbackRedirectBack, w.Header().Get("Location"))
	assert.Equal(t, 1, h.backend.creates, "one row, the signed-in administrator's")
	assertSignedIn(t, h.readBack(h.assertHandshakeRemoved(w, true, true)), *response, before, after)

	records := h.logs.Records()
	require.Len(t, records, 1)
	assert.Equal(t, slog.LevelWarn, records[0].Level)
	assert.Equal(t, "unable to read the page language at sign-in, the session stays on automatic", records[0].Message)
	assert.NotNil(t, records[0].Attrs["error"])
}

// #1127 decision 20: after any sign-in, when the sealed return target does not open for the new
// grant, the person lands on /admin if some admin page opens for them, and on /unauthorized
// carrying the return path otherwise, never looping.
func TestHandleAuthCallbackPost_LandingAfterSignInFollowsGrantedScope(t *testing.T) {
	testCases := []struct {
		name         string
		redirectBack string
		scope        string
		wantLocation string
	}{
		{
			name:         "target opens for new grant (parameterized admin route)",
			redirectBack: "https://adminconsole.example/admin/users/7/authentication?tab=1",
			scope:        "openid authserver:support-users",
			wantLocation: "https://adminconsole.example/admin/users/7/authentication?tab=1",
		},
		{
			name:         "target does not open, some admin page opens -> lands on /admin",
			redirectBack: "https://adminconsole.example/admin/settings/keys",
			scope:        "openid authserver:support-users",
			wantLocation: "https://adminconsole.example/admin",
		},
		{
			name:         "target does not open, no admin page opens -> lands on /unauthorized carrying target",
			redirectBack: "https://adminconsole.example/admin/users/7/authentication",
			scope:        "openid email profile authserver:manage-account",
			wantLocation: "https://adminconsole.example/unauthorized?return_to=%2Fadmin%2Fusers%2F7%2Fauthentication",
		},
		{
			name:         "target is /admin, some admin page opens -> stays on /admin",
			redirectBack: "https://adminconsole.example/admin",
			scope:        "openid authserver:support-users",
			wantLocation: "https://adminconsole.example/admin",
		},
		{
			name:         "target is /admin, no admin page opens -> lands on /unauthorized",
			redirectBack: "https://adminconsole.example/admin",
			scope:        "openid email profile authserver:manage-account",
			wantLocation: "https://adminconsole.example/unauthorized?return_to=%2Fadmin",
		},
		{
			name:         "target is /account/profile with manage-account -> opens",
			redirectBack: "https://adminconsole.example/account/profile",
			scope:        "openid authserver:manage-account",
			wantLocation: "https://adminconsole.example/account/profile",
		},
		{
			name:         "target is / (home) -> always opens",
			redirectBack: "https://adminconsole.example/",
			scope:        "openid",
			wantLocation: "https://adminconsole.example/",
		},
		{
			name:         "target is POST-only admin route (no GET), some admin page opens -> lands on /admin",
			redirectBack: "https://adminconsole.example/admin/users/7/export",
			scope:        "openid authserver:manage",
			wantLocation: "https://adminconsole.example/admin",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			h := newCallbackHarness(t)
			handlertest.RefuseInternalServerError(t, h.httpHelper)

			hs := handshake()
			hs[sessionkeys.RedirectBack] = tc.redirectBack
			resp := h.tokenResponse()
			resp.Scope = tc.scope
			exchanger := &recordingExchanger{response: resp}

			w := h.serve(exchanger, []*http.Cookie{h.handshakeCookie(hs)}, callbackForm())

			require.Equal(t, http.StatusFound, w.Code)
			assert.Equal(t, tc.wantLocation, w.Header().Get("Location"))
		})
	}
}

// Unsafe or oversize redirectBack values in the handshake never send the browser off-origin, to an
// auth/unauthorized loop, or past the 512-byte bound: the callback falls back to the home page.
func TestHandleAuthCallbackPost_UnsafeOrOversizeRedirectBackFallsBackHome(t *testing.T) {
	tooLong := "https://adminconsole.example/account/data?q=" + strings.Repeat("a", render.MaxReturnPathLen)
	testCases := []struct {
		name         string
		redirectBack string
	}{
		{"external host", "https://evil.example/account/data"},
		{"protocol-relative", "//evil.example/account/data"},
		{"encoded leading double slash", "https://adminconsole.example/%2f/evil.example"},
		{"dot-dot traversal", "https://adminconsole.example/admin/../account/data"},
		{"auth logout path", "https://adminconsole.example/auth/logout"},
		{"unauthorized path", "https://adminconsole.example/unauthorized"},
		{"oversize destination", tooLong},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			h := newCallbackHarness(t)
			handlertest.RefuseInternalServerError(t, h.httpHelper)

			hs := handshake()
			hs[sessionkeys.RedirectBack] = tc.redirectBack
			resp := h.tokenResponse()
			resp.Scope = "openid authserver:manage-account authserver:manage"
			exchanger := &recordingExchanger{response: resp}

			w := h.serve(exchanger, []*http.Cookie{h.handshakeCookie(hs)}, callbackForm())

			require.Equal(t, http.StatusFound, w.Code)
			assert.Equal(t, h.baseURL+"/", w.Header().Get("Location"))
		})
	}
}

// Ordinary sign-in keeps a console-sealed same-origin path with non-leading repeated slashes
// (such as /account//evil.example?next=...) on the console's own origin (RFC 9700 section 4.11.1),
// while step-up continues to require canonical paths via render.SafeStepUpReturnTarget.
func TestHandleAuthCallbackPost_OrdinarySignInPreservesSameOriginRepeatedSlashPath(t *testing.T) {
	h := newCallbackHarness(t)
	handlertest.RefuseInternalServerError(t, h.httpHelper)

	const target = "https://adminconsole.example/account//evil.example?next=https%3A%2F%2Fevil.example%2Flanding"
	hs := handshake()
	hs[sessionkeys.RedirectBack] = target
	resp := h.tokenResponse()
	resp.Scope = "openid authserver:manage-account"
	exchanger := &recordingExchanger{response: resp}

	w := h.serve(exchanger, []*http.Cookie{h.handshakeCookie(hs)}, callbackForm())

	require.Equal(t, http.StatusFound, w.Code)
	assert.Equal(t, target, w.Header().Get("Location"))
}

// #1171 decision 5: step-up handshakes carry ExpectedSubject so only the same verified subject can
// finish the step-up, an asserted ACR must meet at least level2_optional (OIDC Core 3.1.3.7 step
// 12), unrelated drafts for the same user survive while cross-identity drafts are discarded,
// cancellation/state mismatch/identity refusal leave the existing console session untouched, lost
// rights follow the permission fallback, and unsafe/arbitrary-query/confirmation/oversize step-up
// targets fall back to /.
func TestHandleAuthCallbackPost_StepUpSubjectBindingCancellationAndSafeReturn(t *testing.T) {
	const originalSub = "subject-original"
	const otherSub = "subject-other"
	originalStored := sessionkeys.StoreTokenResponse(oauth.TokenResponse{
		AccessToken: "existing-access-token",
		IDToken:     "existing-id-token",
		Scope:       "openid authserver:manage-account",
	})

	t.Run("same subject completes step-up, rotates session, preserves unrelated same-user drafts and returns to canonical GET", func(t *testing.T) {
		h := newCallbackHarness(t)
		handlertest.RefuseInternalServerError(t, h.httpHelper)
		sameUserStored := sessionkeys.StoreTokenResponse(oauth.TokenResponse{
			AccessToken: "existing-access-token",
			IDToken:     h.idToken(func(claims jwt.MapClaims) { claims["sub"] = originalSub }),
			Scope:       "openid authserver:manage-account",
		})
		existingCookie := h.seedSession(map[string]any{
			sessionkeys.JWT:                           sameUserStored,
			sessionkeys.RolePermissionsDrafts:         `[{"id":"draft-2"}]`,
			sessionkeys.RememberBrowserSettingsDrafts: `[{"id":"rb-draft-2"}]`,
			sessionkeys.SignInMethodsSettingsDrafts:   `[{"id":"sim-draft-2"}]`,
		})
		hs := handshake()
		hs[sessionkeys.ExpectedSubject] = originalSub
		hs[sessionkeys.RedirectBack] = "https://adminconsole.example/account/data?signed_in_again=1"

		resp := h.tokenResponse()
		resp.IDToken = h.idToken(func(claims jwt.MapClaims) { claims["sub"] = originalSub })
		resp.Scope = "openid authserver:manage-account"
		exchanger := &recordingExchanger{response: resp}

		w := h.serve(exchanger, []*http.Cookie{existingCookie, h.handshakeCookie(hs)}, callbackForm())

		require.Equal(t, http.StatusFound, w.Code)
		assert.Equal(t, "https://adminconsole.example/account/data?signed_in_again=1", w.Header().Get("Location"))
		others := h.assertHandshakeRemoved(w, true, true)
		sess := h.readBack(others)
		assert.NotEqual(t, existingCookie.Value, others[0].Value, "session identifier rotated")
		assert.Equal(t, `[{"id":"draft-2"}]`, sess.Values[sessionkeys.RolePermissionsDrafts],
			"unrelated valid draft for the same user survives step-up")
		assert.Equal(t, `[{"id":"rb-draft-2"}]`, sess.Values[sessionkeys.RememberBrowserSettingsDrafts],
			"unrelated valid remember-browser draft for the same user survives step-up")
		assert.Equal(t, `[{"id":"sim-draft-2"}]`, sess.Values[sessionkeys.SignInMethodsSettingsDrafts],
			"unrelated valid sign-in methods draft for the same user survives step-up")
		stored, ok := sess.Values[sessionkeys.JWT].(sessionkeys.StoredTokenResponse)
		require.True(t, ok)
		assert.Equal(t, "the-access-token", stored.AccessToken)
	})

	t.Run("sign-in as a different user discards prior session's confirmation drafts", func(t *testing.T) {
		h := newCallbackHarness(t)
		handlertest.RefuseInternalServerError(t, h.httpHelper)
		priorUserStored := sessionkeys.StoreTokenResponse(oauth.TokenResponse{
			AccessToken: "existing-access-token",
			IDToken:     h.idToken(func(claims jwt.MapClaims) { claims["sub"] = originalSub }),
			Scope:       "openid authserver:manage",
		})
		existingCookie := h.seedSession(map[string]any{
			sessionkeys.JWT:                           priorUserStored,
			sessionkeys.RolePermissionsDrafts:         `[{"id":"draft-1"}]`,
			sessionkeys.RememberBrowserSettingsDrafts: `[{"id":"rb-draft-1"}]`,
			sessionkeys.SignInMethodsSettingsDrafts:   `[{"id":"sim-draft-1"}]`,
		})
		hs := handshake()

		resp := h.tokenResponse()
		resp.IDToken = h.idToken(func(claims jwt.MapClaims) { claims["sub"] = otherSub })
		exchanger := &recordingExchanger{response: resp}

		w := h.serve(exchanger, []*http.Cookie{existingCookie, h.handshakeCookie(hs)}, callbackForm())

		require.Equal(t, http.StatusFound, w.Code)
		others := h.assertHandshakeRemoved(w, true, true)
		sess := h.readBack(others)
		assert.Nil(t, sess.Values[sessionkeys.RolePermissionsDrafts],
			"drafts must never transfer between identities")
		assert.Nil(t, sess.Values[sessionkeys.RememberBrowserSettingsDrafts],
			"remember-browser drafts must never transfer between identities")
		assert.Nil(t, sess.Values[sessionkeys.SignInMethodsSettingsDrafts],
			"sign-in methods drafts must never transfer between identities")
	})

	t.Run("step-up discards confirmation drafts when existing session belongs to another user", func(t *testing.T) {
		h := newCallbackHarness(t)
		handlertest.RefuseInternalServerError(t, h.httpHelper)
		otherUserStored := sessionkeys.StoreTokenResponse(oauth.TokenResponse{
			AccessToken: "other-access-token",
			IDToken:     h.idToken(func(claims jwt.MapClaims) { claims["sub"] = otherSub }),
			Scope:       "openid authserver:manage",
		})
		existingCookie := h.seedSession(map[string]any{
			sessionkeys.JWT:                           otherUserStored,
			sessionkeys.RolePermissionsDrafts:         `[{"id":"other-users-draft"}]`,
			sessionkeys.RememberBrowserSettingsDrafts: `[{"id":"other-users-rb-draft"}]`,
			sessionkeys.SignInMethodsSettingsDrafts:   `[{"id":"other-users-sim-draft"}]`,
		})
		hs := handshake()
		hs[sessionkeys.ExpectedSubject] = originalSub
		hs[sessionkeys.RedirectBack] = "https://adminconsole.example/account/data?signed_in_again=1"

		resp := h.tokenResponse()
		resp.IDToken = h.idToken(func(claims jwt.MapClaims) { claims["sub"] = originalSub })
		resp.Scope = "openid authserver:manage-account"
		exchanger := &recordingExchanger{response: resp}

		w := h.serve(exchanger, []*http.Cookie{existingCookie, h.handshakeCookie(hs)}, callbackForm())

		require.Equal(t, http.StatusFound, w.Code)
		others := h.assertHandshakeRemoved(w, true, true)
		sess := h.readBack(others)
		assert.Nil(t, sess.Values[sessionkeys.RolePermissionsDrafts],
			"another user's drafts in the browser session must be discarded")
		assert.Nil(t, sess.Values[sessionkeys.RememberBrowserSettingsDrafts],
			"another user's remember-browser drafts in the browser session must be discarded")
		assert.Nil(t, sess.Values[sessionkeys.SignInMethodsSettingsDrafts],
			"another user's sign-in methods drafts in the browser session must be discarded")
	})

	t.Run("sign-in discards confirmation drafts from an unauthenticated prior session", func(t *testing.T) {
		h := newCallbackHarness(t)
		handlertest.RefuseInternalServerError(t, h.httpHelper)
		existingCookie := h.seedSession(map[string]any{
			sessionkeys.RolePermissionsDrafts:         `[{"id":"stale-draft"}]`,
			sessionkeys.RememberBrowserSettingsDrafts: `[{"id":"stale-rb-draft"}]`,
			sessionkeys.SignInMethodsSettingsDrafts:   `[{"id":"stale-sim-draft"}]`,
		})
		hs := handshake()

		resp := h.tokenResponse()
		resp.IDToken = h.idToken(func(claims jwt.MapClaims) { claims["sub"] = originalSub })
		exchanger := &recordingExchanger{response: resp}

		w := h.serve(exchanger, []*http.Cookie{existingCookie, h.handshakeCookie(hs)}, callbackForm())

		require.Equal(t, http.StatusFound, w.Code)
		others := h.assertHandshakeRemoved(w, true, true)
		sess := h.readBack(others)
		assert.Nil(t, sess.Values[sessionkeys.RolePermissionsDrafts],
			"drafts from an unauthenticated prior session must be discarded on sign-in")
		assert.Nil(t, sess.Values[sessionkeys.RememberBrowserSettingsDrafts],
			"remember-browser drafts from an unauthenticated prior session must be discarded on sign-in")
		assert.Nil(t, sess.Values[sessionkeys.SignInMethodsSettingsDrafts],
			"sign-in methods drafts from an unauthenticated prior session must be discarded on sign-in")
	})

	t.Run("different verified subject renders localized 400 refusal and leaves console session untouched", func(t *testing.T) {
		h := newCallbackHarness(t)
		handlertest.RefuseInternalServerError(t, h.httpHelper)
		handlertest.ExpectRender(h.httpHelper, "/layouts/no_menu_layout.html", "/sign_in_error.html").Once()
		existingCookie := h.seedSession(map[string]any{sessionkeys.JWT: originalStored})
		hs := handshake()
		hs[sessionkeys.ExpectedSubject] = originalSub
		hs[sessionkeys.RedirectBack] = "https://adminconsole.example/account/data?signed_in_again=1"

		resp := h.tokenResponse()
		resp.IDToken = h.idToken(func(claims jwt.MapClaims) { claims["sub"] = otherSub })
		exchanger := &recordingExchanger{response: resp}

		w := h.serve(exchanger, []*http.Cookie{existingCookie, h.handshakeCookie(hs)}, callbackForm())

		h.assertRefused(w, true, refusalDifferentUser, slog.LevelWarn)
		assert.Empty(t, w.Header().Get("Location"))
		sess := h.readBack([]*http.Cookie{existingCookie})
		stored, ok := sess.Values[sessionkeys.JWT].(sessionkeys.StoredTokenResponse)
		require.True(t, ok)
		assert.Equal(t, "existing-access-token", stored.AccessToken, "existing session untouched")
	})

	t.Run("missing or empty subject in signed ID token on step-up renders localized 400 refusal without 500 and leaves session untouched", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			mutate func(jwt.MapClaims)
		}{
			{"sub omitted", func(claims jwt.MapClaims) { delete(claims, "sub") }},
			{"sub empty", func(claims jwt.MapClaims) { claims["sub"] = "" }},
		} {
			t.Run(tc.name, func(t *testing.T) {
				h := newCallbackHarness(t)
				handlertest.RefuseInternalServerError(t, h.httpHelper)
				handlertest.ExpectRender(h.httpHelper, "/layouts/no_menu_layout.html", "/sign_in_error.html").Once()
				existingCookie := h.seedSession(map[string]any{sessionkeys.JWT: originalStored})
				hs := handshake()
				hs[sessionkeys.ExpectedSubject] = originalSub
				hs[sessionkeys.RedirectBack] = "https://adminconsole.example/account/data?signed_in_again=1"

				resp := h.tokenResponse()
				resp.IDToken = h.idToken(tc.mutate)
				exchanger := &recordingExchanger{response: resp}

				w := h.serve(exchanger, []*http.Cookie{existingCookie, h.handshakeCookie(hs)}, callbackForm())

				h.assertRefused(w, true, refusalDifferentUser, slog.LevelWarn)
				assert.Empty(t, w.Header().Get("Location"))
				assert.Equal(t, 0, h.backend.creates, "session must not rotate")
				sess := h.readBack([]*http.Cookie{existingCookie})
				stored, ok := sess.Values[sessionkeys.JWT].(sessionkeys.StoredTokenResponse)
				require.True(t, ok)
				assert.Equal(t, "existing-access-token", stored.AccessToken)
			})
		}
	})

	t.Run("missing subject on ordinary sign-in preserves 500 unverified refusal", func(t *testing.T) {
		h := newCallbackHarness(t)
		handlertest.RefuseInternalServerError(t, h.httpHelper)
		handlertest.ExpectRender(h.httpHelper, "/layouts/no_menu_layout.html", "/sign_in_error.html").Once()
		hs := handshake()

		resp := h.tokenResponse()
		resp.IDToken = h.idToken(func(claims jwt.MapClaims) { delete(claims, "sub") })
		exchanger := &recordingExchanger{response: resp}

		w := h.serve(exchanger, []*http.Cookie{h.handshakeCookie(hs)}, callbackForm())

		h.assertRefused(w, true, refusalUnverified, slog.LevelError)
	})

	t.Run("step-up rejects signed same-subject ID token asserting level 1 before session rotation", func(t *testing.T) {
		h := newCallbackHarness(t)
		handlertest.RefuseInternalServerError(t, h.httpHelper)
		handlertest.ExpectRender(h.httpHelper, "/layouts/no_menu_layout.html", "/sign_in_error.html").Once()
		existingCookie := h.seedSession(map[string]any{sessionkeys.JWT: originalStored})
		hs := handshake()
		hs[sessionkeys.ExpectedSubject] = originalSub
		hs[sessionkeys.RedirectBack] = "https://adminconsole.example/account/data?signed_in_again=1"

		resp := h.tokenResponse()
		resp.IDToken = h.idToken(func(claims jwt.MapClaims) {
			claims["sub"] = originalSub
			claims["acr"] = "urn:goiabada:level1"
		})
		exchanger := &recordingExchanger{response: resp}

		w := h.serve(exchanger, []*http.Cookie{existingCookie, h.handshakeCookie(hs)}, callbackForm())

		h.assertRefused(w, true, refusalUnverified, slog.LevelError)
		assert.Empty(t, w.Header().Get("Location"))
		assert.Equal(t, 0, h.backend.creates, "session must not rotate")
		sess := h.readBack([]*http.Cookie{existingCookie})
		stored, ok := sess.Values[sessionkeys.JWT].(sessionkeys.StoredTokenResponse)
		require.True(t, ok)
		assert.Equal(t, "existing-access-token", stored.AccessToken, "existing session untouched")
	})

	t.Run("step-up accepts signed same-subject ID token asserting level2_optional or level2_mandatory", func(t *testing.T) {
		for _, acr := range []string{"urn:goiabada:level2_optional", "urn:goiabada:level2_mandatory"} {
			t.Run(acr, func(t *testing.T) {
				h := newCallbackHarness(t)
				handlertest.RefuseInternalServerError(t, h.httpHelper)
				existingCookie := h.seedSession(map[string]any{sessionkeys.JWT: originalStored})
				hs := handshake()
				hs[sessionkeys.ExpectedSubject] = originalSub
				hs[sessionkeys.RedirectBack] = "https://adminconsole.example/account/data?signed_in_again=1"

				resp := h.tokenResponse()
				resp.IDToken = h.idToken(func(claims jwt.MapClaims) {
					claims["sub"] = originalSub
					claims["acr"] = acr
				})
				resp.Scope = "openid authserver:manage-account"
				exchanger := &recordingExchanger{response: resp}

				w := h.serve(exchanger, []*http.Cookie{existingCookie, h.handshakeCookie(hs)}, callbackForm())

				require.Equal(t, http.StatusFound, w.Code)
				assert.Equal(t, "https://adminconsole.example/account/data?signed_in_again=1", w.Header().Get("Location"))
				others := h.assertHandshakeRemoved(w, true, true)
				assert.NotEqual(t, existingCookie.Value, others[0].Value, "session identifier rotated")
			})
		}
	})

	t.Run("ordinary sign-in still accepts level 1 ID token", func(t *testing.T) {
		h := newCallbackHarness(t)
		handlertest.RefuseInternalServerError(t, h.httpHelper)
		hs := handshake()

		resp := h.tokenResponse()
		resp.IDToken = h.idToken(func(claims jwt.MapClaims) {
			claims["sub"] = originalSub
			claims["acr"] = "urn:goiabada:level1"
		})
		exchanger := &recordingExchanger{response: resp}

		w := h.serve(exchanger, []*http.Cookie{h.handshakeCookie(hs)}, callbackForm())

		require.Equal(t, http.StatusFound, w.Code)
		h.assertHandshakeRemoved(w, true, true)
	})

	t.Run("cancellation or denial renders refusal page and leaves console session untouched", func(t *testing.T) {
		h := newCallbackHarness(t)
		handlertest.RefuseInternalServerError(t, h.httpHelper)
		handlertest.ExpectRender(h.httpHelper, "/layouts/no_menu_layout.html", "/sign_in_error.html").Once()
		existingCookie := h.seedSession(map[string]any{sessionkeys.JWT: originalStored})
		hs := handshake()
		hs[sessionkeys.ExpectedSubject] = originalSub
		hs[sessionkeys.RedirectBack] = "https://adminconsole.example/account/data?signed_in_again=1"

		exchanger := &recordingExchanger{}
		form := url.Values{
			"state":             {callbackState},
			"error":             {"access_denied"},
			"error_description": {"The user cancelled the sign-in."},
		}

		w := h.serve(exchanger, []*http.Cookie{existingCookie, h.handshakeCookie(hs)}, form)

		assert.False(t, exchanger.called)
		h.assertRefused(w, true, signInRefusal{
			http.StatusBadRequest,
			"adminconsole.sign_in_error.refused.title",
			"adminconsole.sign_in_error.refused.body_description",
			false,
		}, slog.LevelWarn)
		assert.Empty(t, w.Header().Get("Location"))
		sess := h.readBack([]*http.Cookie{existingCookie})
		stored, ok := sess.Values[sessionkeys.JWT].(sessionkeys.StoredTokenResponse)
		require.True(t, ok)
		assert.Equal(t, "existing-access-token", stored.AccessToken)
	})

	t.Run("state mismatch during step-up leaves console session untouched", func(t *testing.T) {
		h := newCallbackHarness(t)
		handlertest.RefuseInternalServerError(t, h.httpHelper)
		handlertest.ExpectRender(h.httpHelper, "/layouts/no_menu_layout.html", "/sign_in_error.html").Once()
		existingCookie := h.seedSession(map[string]any{sessionkeys.JWT: originalStored})
		hs := handshake()
		hs[sessionkeys.ExpectedSubject] = originalSub

		exchanger := &recordingExchanger{}
		form := url.Values{"state": {"wrong-state"}, "code": {callbackCode}}

		w := h.serve(exchanger, []*http.Cookie{existingCookie, h.handshakeCookie(hs)}, form)

		assert.False(t, exchanger.called)
		h.assertRefused(w, false, refusalSession, slog.LevelWarn)
		sess := h.readBack([]*http.Cookie{existingCookie})
		stored, ok := sess.Values[sessionkeys.JWT].(sessionkeys.StoredTokenResponse)
		require.True(t, ok)
		assert.Equal(t, "existing-access-token", stored.AccessToken)
	})

	t.Run("lost admin rights during step-up falls back to unauthorized without looping", func(t *testing.T) {
		h := newCallbackHarness(t)
		handlertest.RefuseInternalServerError(t, h.httpHelper)
		hs := handshake()
		hs[sessionkeys.ExpectedSubject] = originalSub
		hs[sessionkeys.RedirectBack] = "https://adminconsole.example/admin/clients?signed_in_again=1"

		resp := h.tokenResponse()
		resp.IDToken = h.idToken(func(claims jwt.MapClaims) { claims["sub"] = originalSub })
		resp.Scope = "openid"
		exchanger := &recordingExchanger{response: resp}

		w := h.serve(exchanger, []*http.Cookie{h.handshakeCookie(hs)}, callbackForm())

		require.Equal(t, http.StatusFound, w.Code)
		assert.Equal(t, "https://adminconsole.example/unauthorized?return_to=%2Fadmin%2Fclients%3Fsigned_in_again%3D1",
			w.Header().Get("Location"))
	})

	t.Run("step-up rejects arbitrary query or confirmation destination and falls back home", func(t *testing.T) {
		for _, bad := range []string{
			"https://adminconsole.example/admin/clients?signed_in_again=1&extra=1",
			"https://adminconsole.example/admin//evil.example?signed_in_again=1",
			"https://adminconsole.example/admin/roles/5/permissions/confirm?signed_in_again=1",
			"https://adminconsole.example/admin/resources/validate-permission?signed_in_again=1",
		} {
			h := newCallbackHarness(t)
			handlertest.RefuseInternalServerError(t, h.httpHelper)
			hs := handshake()
			hs[sessionkeys.ExpectedSubject] = originalSub
			hs[sessionkeys.RedirectBack] = bad

			resp := h.tokenResponse()
			resp.IDToken = h.idToken(func(claims jwt.MapClaims) { claims["sub"] = originalSub })
			resp.Scope = "openid authserver:manage-account authserver:manage"
			exchanger := &recordingExchanger{response: resp}

			w := h.serve(exchanger, []*http.Cookie{h.handshakeCookie(hs)}, callbackForm())

			require.Equal(t, http.StatusFound, w.Code)
			assert.Equal(t, "https://adminconsole.example/", w.Header().Get("Location"), bad)
		}
	})
}
