// Package reqctx holds the admin console's request-scoped values, including the token set and
// the operation that clears it if the API refuses it. Each has a typed accessor over an
// unexported key. The token set and public settings are each written by one middleware,
// and callers that require them report an absence with ErrNoJWTInfo or ErrNoSettings (#440).
// Safe mode is a boolean that defaults to false when unset, written by
// middleware.SafeMode and by the sign-in callback. It is the twin of the auth server's
// internal/reqctx (#433).
//
// The keys are unexported, so nothing outside this package can write any of the values or
// read one under the wrong type, and forbidigo in .golangci.yml refuses raw context.WithValue
// calls and Value calls on direct context.Context receivers (and type aliases) everywhere else in
// the module's production code (including subdirectories of this package), though it does not see
// Value promoted through a struct or named interface embedding context.Context. The settings key
// once shared its spelling with the auth server's, which was never one key: a context key does not
// leave the process that set it, and the two processes store different types under theirs (#351).
package reqctx

import (
	"context"
	"errors"

	"github.com/leodip/goiabada/adminconsole/internal/oauthclient"
	"github.com/leodip/goiabada/core/api"
)

// ErrNoJWTInfo is what a reader answers its request with when no token set is on the context.
// Every route that reads one is mounted under RequiresAbilities or RequiresAccess, which sends a
// browser without one to sign in, so reaching a reader without it is a wiring defect.
var ErrNoJWTInfo = errors.New("no token set on the request context")

// ErrNoSettings is what a reader answers its request with when the settings middleware did not
// run before it: every application route is mounted under that middleware, so reaching a reader
// without settings is a wiring defect, not a condition a request can produce.
var ErrNoSettings = errors.New("no settings on the request context")

type key int

const (
	jwtInfoKey key = iota
	settingsKey
	safeModeKey
	clearRefusedTokensKey
	adminChallengeKey
	adminVerificationKey
)

func WithJWTInfo(ctx context.Context, jwtInfo oauthclient.JWTInfo) context.Context {
	return context.WithValue(ctx, jwtInfoKey, jwtInfo)
}

// JWTInfoFrom answers false when the browser holds no signed-in session, which the access check and
// the page language treat as an anonymous request and every other reader as ErrNoJWTInfo.
func JWTInfoFrom(ctx context.Context) (oauthclient.JWTInfo, bool) {
	jwtInfo, ok := ctx.Value(jwtInfoKey).(oauthclient.JWTInfo)
	return jwtInfo, ok
}

func WithSettings(ctx context.Context, s *api.PublicSettingsResponse) context.Context {
	return context.WithValue(ctx, settingsKey, s)
}

// SettingsFrom answers false both when no settings were written and when a nil pointer was, so a
// caller that sees true can dereference the value.
func SettingsFrom(ctx context.Context) (*api.PublicSettingsResponse, bool) {
	s, ok := ctx.Value(settingsKey).(*api.PublicSettingsResponse)
	return s, ok && s != nil
}

// WithAdminVerification records the policy obtained over the private session transport.
func WithAdminVerification(ctx context.Context, policy string) context.Context {
	return context.WithValue(ctx, adminVerificationKey, policy)
}

func AdminVerificationFrom(ctx context.Context) string {
	policy, _ := ctx.Value(adminVerificationKey).(string)
	return policy
}

// WithSafeMode records whether the request is in safe mode: its console session is, its URL asks
// for it with goiabada_safe_mode=true, or a sign-in callback carries it in its handshake (#816
// decision 2). middleware.SafeMode and the sign-in callback write it.
func WithSafeMode(ctx context.Context, on bool) context.Context {
	return context.WithValue(ctx, safeModeKey, on)
}

// SafeModeFrom is whether the request is in safe mode: its pages are drawn from the brand's safe
// stylesheets, and every authorization request it sends asks for safe mode. A request nothing marked
// is not.
func SafeModeFrom(ctx context.Context) bool {
	on, _ := ctx.Value(safeModeKey).(bool)
	return on
}

// WithClearRefusedTokens binds the API refusal to the session and tokens used on this request.
func WithClearRefusedTokens(ctx context.Context, clearTokens func() error) context.Context {
	return context.WithValue(ctx, clearRefusedTokensKey, clearTokens)
}

// ClearRefusedTokens does nothing when there is no signed-in session to clear.
func ClearRefusedTokens(ctx context.Context) error {
	clearTokens, _ := ctx.Value(clearRefusedTokensKey).(func() error)
	if clearTokens == nil {
		return nil
	}
	return clearTokens()
}

// WithAdminChallenge binds the fallback for API challenges on ordinary admin reads.
func WithAdminChallenge(ctx context.Context, challenge func(script bool)) context.Context {
	return context.WithValue(ctx, adminChallengeKey, challenge)
}

// AnswerAdminChallenge reports whether this request has an admin challenge handler.
func AnswerAdminChallenge(ctx context.Context, script bool) bool {
	challenge, ok := ctx.Value(adminChallengeKey).(func(bool))
	if ok {
		challenge(script)
	}
	return ok
}
