// Package handlertest carries the wiring every admin console handler test builds by hand: the
// values a handler reads off its request context, the path values its URL carries, and
// the expectations and call-log reads its rendering performs against the HTTPHelper mock.
//
// It is a sibling of internal/handlers rather than a child on purpose. The dead-interface guard
// walks the adminconsole/internal/handlers subtree and has nothing to say about test support; a
// child package would be swept into it (#350). Its synthetic context.Background() requests are
// exempt from the request-path context forbidigo rule in .golangci.yml as a test-support package.
//
// It holds no assertions of its own about any handler. Everything here builds an input or reads an
// output back, so a case that adopts it asserts exactly what it asserted before.
package handlertest

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"

	"github.com/leodip/goiabada/adminconsole/internal/oauthclient"
	"github.com/leodip/goiabada/adminconsole/internal/reqctx"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/oauth"
)

// AccessToken is the bearer WithAccessToken puts on the context. Every admin console handler test
// used the same literal before this package existed, and the one case that asserts which token
// reached the API client reads it from here rather than repeating it.
const AccessToken = "an-access-token"

// Option adjusts what Request builds. An option that is not given leaves its value off the request
// entirely, which is the distinction the tables covering an unauthenticated visitor depend on:
// without WithAccessToken there is no token set at all, not an empty one.
type Option func(*requestSpec)

type requestSpec struct {
	body        io.Reader
	contentType string
	pathValues  [][2]string
	accessToken *string
	jwtInfo     *oauthclient.JWTInfo
	settings    *api.PublicSettingsResponse
	hasSettings bool
	locale      string
}

// Request builds a request carrying what the options ask for and nothing else. Its context is
// Background with those values on it, as httptest.NewRequest's would be: a test has no request
// above it whose context this one could inherit.
func Request(method, target string, opts ...Option) *http.Request {
	spec := &requestSpec{}
	for _, opt := range opts {
		opt(spec)
	}

	req := httptest.NewRequestWithContext(context.Background(), method, target, spec.body)
	if spec.contentType != "" {
		req.Header.Set("Content-Type", spec.contentType)
	}

	for _, value := range spec.pathValues {
		req.SetPathValue(value[0], value[1])
	}

	ctx := req.Context()
	if spec.jwtInfo != nil {
		ctx = reqctx.WithJWTInfo(ctx, *spec.jwtInfo)
	} else if spec.accessToken != nil {
		ctx = reqctx.WithJWTInfo(ctx,
			oauthclient.JWTInfo{TokenResponse: oauth.TokenResponse{AccessToken: *spec.accessToken}})
	}
	if spec.hasSettings {
		ctx = reqctx.WithSettings(ctx, spec.settings)
	}
	if spec.locale != "" {
		ctx = i18n.WithLocale(ctx, true, spec.locale)
	}
	return req.WithContext(ctx)
}

// WithAccessToken puts a token set carrying AccessToken on the context, which is where every admin
// console handler reads the bearer it forwards to the API. Without it a handler answers 500
// before reaching anything most cases are about.
func WithAccessToken() Option {
	return func(spec *requestSpec) {
		token := AccessToken
		spec.accessToken = &token
	}
}

// WithJWTInfo puts a whole oauthclient.JWTInfo on the context, for the handlers that read the
// verified ID token rather than the raw bearer alone. WithAccessToken fills
// TokenResponse.AccessToken and leaves IDToken nil, which is indistinguishable from a visitor who
// never authenticated: the logout page, which requires both, takes its unauthenticated arm.
//
// It replaces whatever WithAccessToken set, so the two are not combined.
func WithJWTInfo(jwtInfo oauthclient.JWTInfo) Option {
	return func(spec *requestSpec) {
		spec.jwtInfo = &jwtInfo
	}
}

// WithPathValue sets one path value, as the router would have bound it from the pattern, which is
// what the handler reads through r.PathValue. A handler reached through a router needs none of
// these; a handler called directly, which is most of them, reads an empty string for every
// parameter without them.
func WithPathValue(name, value string) Option {
	return func(spec *requestSpec) {
		spec.pathValues = append(spec.pathValues, [2]string{name, value})
	}
}

// WithLocale resolves the request to a catalog, as the locale middleware does in production, so
// what the handler renders through i18n is in that language. Without it the handler renders in
// English, the catalog an unlocalized context falls back to.
func WithLocale(tag string) Option {
	return func(spec *requestSpec) {
		spec.locale = tag
	}
}

// WithSettings puts the settings on the context through reqctx, as the settings-cache middleware
// does in production.
func WithSettings(settings *api.PublicSettingsResponse) Option {
	return func(spec *requestSpec) {
		spec.settings = settings
		spec.hasSettings = true
	}
}

// WithForm gives the request a form-encoded body and the header that declares it, which together
// are what the handlers read through r.PostFormValue.
func WithForm(form url.Values) Option {
	return func(spec *requestSpec) {
		WithBody(strings.NewReader(form.Encode()))(spec)
		WithContentType("application/x-www-form-urlencoded")(spec)
	}
}

// WithBody gives the request a body and no Content-Type, which is what the AJAX endpoints reading
// a JSON entity off r.Body receive from the console's own scripts.
func WithBody(body io.Reader) Option {
	return func(spec *requestSpec) {
		spec.body = body
	}
}

// WithContentType declares the body's media type.
func WithContentType(contentType string) Option {
	return func(spec *requestSpec) {
		spec.contentType = contentType
	}
}
