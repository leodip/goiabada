package middleware

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/leodip/goiabada/authserver/internal/liveness"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/core/abilities"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/oauth"
)

// RequireBearerTokenScope requires a bearer token carrying requiredScope.
func (m *BearerToken) RequireBearerTokenScope(requiredScope string) func(http.Handler) http.Handler {
	return m.RequireBearerTokenScopeAnyOf([]string{requiredScope})
}

// RequireBearerTokenScopeAnyOf requires a bearer token carrying ANY of requiredScopes (OR logic).
//
// No token in the context is a request that presented no bearer credential, since
// JWTAuthorizationHeaderToContext has already refused every presented token it did not store. It
// is answered 401 with challenges that carry no error: RFC 6750 section 3.1, a request lacking any
// authentication information SHOULD NOT be told an error code (#435).
func (m *BearerToken) RequireBearerTokenScopeAnyOf(requiredScopes []string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			jwtToken, ok := reqctx.BearerTokenFrom(r.Context())
			if !ok {
				m.refusals.missing(w, r)
				return
			}

			// Check if token has ANY of the required scopes
			hasRequiredScope := false
			for _, scope := range requiredScopes {
				if jwtToken.HasScope(scope) {
					hasRequiredScope = true
					break
				}
			}

			if !hasRequiredScope {
				m.refusals.forbidden(w, r, "INSUFFICIENT_SCOPE", "Insufficient scope.", schemesOf(r.Context()))
				return
			}

			// Add validated token to context for handlers to use
			next.ServeHTTP(w, r.WithContext(reqctx.WithValidatedToken(r.Context(), jwtToken)))
		})
	}
}

// RequireUserBoundToken rejects bearer tokens that do not represent an authenticated
// user. Endpoints behind this guard resolve the acting user from the `sub` claim, and
// for a client_credentials token `sub` is the CLIENT identifier, not a user subject
// (issuance/grant_client_credentials.go, IssueClientCredentialsGrant). A client whose identifier
// happened to equal a user's subject could therefore act as that user: a 36-character
// UUID is a valid client identifier whenever its first hex digit is a-f.
//
// Neither existing guard catches this. RequireBearerTokenScope checks only the scope
// string, and RequireValidSession finds no user in a client_credentials token, so it judges
// only the token itself, its client, its jti, its issuing flow and every permission scope it
// carries.
//
// The discriminator is the `auth_time` claim, NOT `sid`. `sid` is conditional: it is set
// only when a session exists, so ROPC tokens issued without a browser session have none
// and requiring it would break them. `auth_time` is set unconditionally by
// generateAccessTokenCore, the single generator every user access token passes through
// (authorization code, authorization code refresh, implicit, ROPC, ROPC refresh), while
// the client_credentials claim set is built separately and never contains it.
//
// What reaches it is an access token issued for authserver, a user's or a client's:
// JWTAuthorizationHeaderToContext stores a token in this context key only after
// DecodeAndValidateTokenString succeeds and only when its typ is Bearer and its aud names
// authserver, so refresh and ID tokens never get here (#401), and this guard's one question
// is which of the two access-token kinds it holds.
//
// Presence only, never the value. That is safe because those claims are server-issued and
// cannot be forged, and the guard has no use for the value: when the user authenticated says
// nothing about whether a user is present.
//
// This is a dependency, not an assumption: if a future change ever puts an unvalidated
// token into reqctx.WithBearerToken, this guard weakens with it. And if a sixth user-token
// path is ever added that bypasses generateAccessTokenCore, this guard silently locks it
// out of these endpoints. It fails closed, which is the right direction for a guard whose
// job is to establish that a user is present.
func (m *BearerToken) RequireUserBoundToken() func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// Mirrors RequireBearerTokenScopeAnyOf exactly, so this guard introduces no new
			// response shape for the "no token" case.
			jwtToken, ok := reqctx.BearerTokenFrom(r.Context())
			if !ok {
				m.refusals.missing(w, r)
				return
			}

			if _, hasAuthTime := jwtToken.Claims["auth_time"]; !hasAuthTime {
				slog.WarnContext(r.Context(), "rejecting bearer token on a user-context endpoint: no auth_time claim, so the token was not issued for a user",
					"sub", jwtToken.StringClaim("sub"))
				// RFC 6750 §3.1 defines only invalid_request, invalid_token and
				// insufficient_scope, none of which means "wrong token type". forbidden
				// maps every bearer 403 to insufficient_scope, which keeps the
				// WWW-Authenticate header conformant; on the API the JSON ErrorCode carries the
				// precise reason, which is how every other guard in this file distinguishes its cases.
				m.refusals.forbidden(w, r, "USER_CONTEXT_REQUIRED",
					"This endpoint requires an access token issued for a user. Tokens obtained through the client credentials grant are not accepted.", schemesOf(r.Context()))
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}

// RequireValidSession rejects bearer tokens that are not access tokens under RFC 9068 or no
// longer represent live, current authentication state, as liveness.AccessToken judges it: the
// at+jwt header, the configured issuer and the client the token names, then the user, the session
// the token names and the authentication generation, the grant or jti, any renamed authserver
// permission from before the rename, the issuing flow, and last,
// permission authority (for a user's token, the client's administrative scope allowance when
// applicable, and for every token, every resource:permission scope it carries). The check decides;
// this guard answers and logs. Each refusal is 401 invalid_token. A refusal of the token itself,
// of its client, of its grant or jti, of a renamed authserver permission, of its issuing flow, or
// of its permission authority answers
// what a token that does not parse answers, "The access token is invalid.", so an access token
// issued before #676, one from another issuer, one whose client is disabled or gone, one whose
// grant was revoked, one without a grant revoked by its jti, one carrying a renamed authserver
// permission from before the rename, one whose issuing flow is off for its
// client, and one whose permission authority ended all read as one (#676, #944, #968, #969, #1126). Of
// the rest, only two descriptions say why: a blank subject and an expired session. Every other
// refusal reuses "Session has been terminated", a session of another user included (#133): a
// presenter has already proven it holds the token, but the wording still reaches a caller, and a
// distinct message would say which sessions exist.
//
// A client credentials token passes once its own checks, its client's, its jti's, its issuing
// flow's and every permission scope it carries do, since the check finds no user to check anything
// about.
// The middleware also passes through when the request has no bearer token at all, since
// enforcing "must be authenticated" belongs to a scope middleware running alongside this one.
//
// A live token puts its client's database id on the context with reqctx.WithValidatedClientID, and
// a live user's token puts that user's id on the context with reqctx.WithActingUserID, both from
// the rows the check has just read, so /userinfo filters client-scoped claims against the verified
// client identity (#1119 decision 4) and the audit logger records who acted without reading the
// user again (#780 decision 2).
//
// Reads reqctx.BearerTokenFrom (set by JWTAuthorizationHeaderToContext),
// not reqctx.ValidatedTokenFrom, so it works regardless of whether a scope
// middleware ran first.
func (m *BearerToken) RequireValidSession(database liveness.Database) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			jwtToken, ok := reqctx.BearerTokenFrom(r.Context())
			if !ok {
				next.ServeHTTP(w, r)
				return
			}

			// Missing settings are passed on as nil: the check refuses a header that is not at+jwt
			// without them, and answers anything else as the fault below.
			settings, _ := reqctx.SettingsFrom(r.Context())
			verdict, err := liveness.AccessToken(r.Context(), database, jwtToken, settings, time.Now().UTC())
			if err != nil {
				if errors.Is(err, liveness.ErrNoSettings) {
					// The check reached a session's bounds on a request the settings middleware
					// never ran for: the wiring defect reqctx names.
					err = reqctx.ErrNoSettings
				}
				m.refusals.internalError(w, r, err, verdict.SessionIdentifier)
				return
			}

			// Each refusal is logged here. Token, client, grant, jti, flow and permission refusals
			// answer invalidTokenDescription directly, and BlankSubject and SessionExpired answer
			// their own descriptions; the remaining user and session refusals share "Session has
			// been terminated" below the switch.
			sid := verdict.SessionIdentifier
			switch verdict.Refusal {
			case liveness.Live:
				// The user and client the check found are the ones whose token made the request:
				// the audit logger records the user as logged_in_user_id (a client credentials
				// token has none; #780 decision 2), and /userinfo filters role claims against the
				// verified client id (#1119 decision 4).
				ctx := r.Context()
				if verdict.User != nil {
					ctx = reqctx.WithActingUserID(ctx, verdict.User.ID)
				}
				if verdict.Client != nil {
					ctx = reqctx.WithValidatedClientID(ctx, verdict.Client.ID)
				}
				next.ServeHTTP(w, r.WithContext(ctx))
				return
			case liveness.NotAnAccessTokenHeader:
				slog.WarnContext(r.Context(), "rejecting bearer token: the header's typ is not at+jwt",
					"typ", jwtToken.Header["typ"])
				m.refusals.invalidToken(w, r, invalidTokenDescription, schemesOf(r.Context()))
				return
			case liveness.ForeignIssuer:
				slog.WarnContext(r.Context(), "rejecting bearer token: iss is not the configured issuer",
					"iss", jwtToken.StringClaim("iss"))
				m.refusals.invalidToken(w, r, invalidTokenDescription, schemesOf(r.Context()))
				return
			case liveness.ClientNotFound:
				slog.WarnContext(r.Context(), "rejecting bearer token: client_id does not resolve to a client",
					"client_id", jwtToken.StringClaim("client_id"))
				m.refusals.invalidToken(w, r, invalidTokenDescription, schemesOf(r.Context()))
				return
			case liveness.ClientDisabled:
				slog.WarnContext(r.Context(), "rejecting bearer token: client is disabled",
					"client_id", verdict.Client.ClientIdentifier)
				m.refusals.invalidToken(w, r, invalidTokenDescription, schemesOf(r.Context()))
				return
			case liveness.GrantRevoked:
				slog.WarnContext(r.Context(), "rejecting bearer token: its grant has been revoked",
					"grant_id", jwtToken.StringClaim("grant_id"))
				m.refusals.invalidToken(w, r, invalidTokenDescription, schemesOf(r.Context()))
				return
			case liveness.AccessTokenRevoked:
				slog.WarnContext(r.Context(), "rejecting bearer token: it has been revoked",
					"jti", jwtToken.StringClaim("jti"))
				m.refusals.invalidToken(w, r, invalidTokenDescription, schemesOf(r.Context()))
				return
			case liveness.PermissionRenamed:
				if verdict.User != nil {
					slog.WarnContext(r.Context(), "rejecting bearer token: carries a renamed authserver permission from before the rename",
						"user_id", verdict.User.ID,
						"scope", verdict.Scope)
				} else {
					slog.WarnContext(r.Context(), "rejecting bearer token: carries a renamed authserver permission from before the rename",
						"client_identifier", verdict.Client.ClientIdentifier,
						"scope", verdict.Scope)
				}
				m.refusals.invalidToken(w, r, invalidTokenDescription, schemesOf(r.Context()))
				return
			case liveness.FlowDisabled:
				slog.WarnContext(r.Context(), "rejecting bearer token: issuing flow is disabled for client",
					"client_identifier", verdict.Client.ClientIdentifier,
					"flow", verdict.Flow)
				m.refusals.invalidToken(w, r, invalidTokenDescription, schemesOf(r.Context()))
				return
			case liveness.AdministrativeScopeNotAllowed:
				slog.WarnContext(r.Context(), "rejecting bearer token: client is no longer allowed to request administrative scopes",
					"client_id", verdict.Client.ClientIdentifier,
					"user_id", verdict.User.ID,
					"scope", verdict.Scope)
				m.refusals.invalidToken(w, r, invalidTokenDescription, schemesOf(r.Context()))
				return
			case liveness.PermissionNotHeld:
				if verdict.User != nil {
					slog.WarnContext(r.Context(), "rejecting bearer token: user no longer holds permission",
						"user_id", verdict.User.ID,
						"scope", verdict.Scope)
				} else {
					slog.WarnContext(r.Context(), "rejecting bearer token: client no longer holds permission",
						"client_identifier", verdict.Client.ClientIdentifier,
						"scope", verdict.Scope)
				}
				m.refusals.invalidToken(w, r, invalidTokenDescription, schemesOf(r.Context()))
				return
			case liveness.BlankSubject:
				slog.WarnContext(r.Context(), "rejecting bearer token: user token has no sub claim")
				m.refusals.invalidToken(w, r, "Invalid token subject", schemesOf(r.Context()))
				return
			case liveness.UserNotFound:
				slog.WarnContext(r.Context(), "rejecting bearer token: subject does not resolve to a user")
			case liveness.UserDisabled:
				slog.WarnContext(r.Context(), "rejecting bearer token: user account is disabled", "user_id", verdict.User.ID)
			case liveness.TokenGenerationSuperseded:
				slog.WarnContext(r.Context(), "rejecting bearer token: superseded authentication generation",
					"user_id", verdict.User.ID)
			case liveness.SessionNotFound:
				slog.WarnContext(r.Context(), "rejecting bearer token: underlying user session has been terminated",
					"session_identifier", sid)
			case liveness.SessionOfAnotherUser:
				slog.WarnContext(r.Context(), "rejecting bearer token: session belongs to a different user",
					"session_identifier", sid, "session_id", verdict.Session.ID,
					"session_user_id", verdict.Session.UserID, "user_id", verdict.User.ID)
			case liveness.SessionExpired:
				slog.WarnContext(r.Context(), "rejecting bearer token: underlying user session has expired",
					"session_identifier", sid, "session_id", verdict.Session.ID)
				m.refusals.invalidToken(w, r, "Session has expired", schemesOf(r.Context()))
				return
			case liveness.SessionGenerationSuperseded:
				slog.WarnContext(r.Context(), "rejecting bearer token: session is on a superseded authentication generation",
					"session_identifier", sid, "session_id", verdict.Session.ID, "user_id", verdict.User.ID)
			default:
				slog.WarnContext(r.Context(), "rejecting bearer token: liveness check refused it", "refusal", int(verdict.Refusal))
			}
			m.refusals.invalidToken(w, r, "Session has been terminated", schemesOf(r.Context()))
		})
	}
}

// ActingUser answers the audit logger's acting user: the user whose token RequireValidSession
// found live, read off the context it wrote. It sits beside that guard because it reads what the
// guard wrote, as AuditSwitches sits beside Settings, and it is the logger's port so the audit
// package reads nothing off a context itself (#433). A request the guard never ran for, a browser
// sign-in, the recover command and a client credentials token answer none (#780 decision 2).
type ActingUser struct{}

func (ActingUser) ActingUserID(ctx context.Context) (int64, bool) {
	return reqctx.ActingUserIDFrom(ctx)
}

// RequireAdminConsoleClient admits only an access token issued to the admin console's own client,
// whatever else the token carries. It is the route guard of the Account API operations that only the
// console's own pages may call, such as deleting the account (#783 decision 3): a client the user
// granted authserver:manage-account still reaches the rest of the Account API, but not these.
// PUT /api/v1/account/otp runs it from its handler, over an enable alone (#943 decision 2).
//
// It reads the token's client_id claim, which every access token carries (RFC 9068 section 2.2),
// matched exactly as the token endpoint matches a client identifier. Mounted after
// RequireValidSession, which has already resolved that claim to a live, enabled client.
//
// The refusal is 403 CLIENT_NOT_ALLOWED with the insufficient_scope challenge: RFC 6750 section 3.1
// defines insufficient_scope as "the request requires higher privileges than provided by the access
// token", answered 403, and no scope the client could ask for reaches the route, which is what the
// API envelope's code says. The sentence is English, as every bearer refusal is.
func (m *BearerToken) RequireAdminConsoleClient() func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// Mirrors RequireBearerTokenScopeAnyOf, so this guard adds no response shape of its
			// own for the "no token" case.
			jwtToken, ok := reqctx.BearerTokenFrom(r.Context())
			if !ok {
				m.refusals.missing(w, r)
				return
			}

			if jwtToken.StringClaim("client_id") != builtin.AdminConsoleClientIdentifier {
				slog.WarnContext(r.Context(), "rejecting bearer token: issued to a client other than the admin console's",
					"client_id", jwtToken.StringClaim("client_id"))
				m.refusals.forbidden(w, r, "CLIENT_NOT_ALLOWED",
					"This endpoint accepts only access tokens issued to the admin console's own client.", schemesOf(r.Context()))
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}

// RequireAbility requires a bearer token satisfying ability's scope sets from core/abilities.
//
// Refusals match RequireBearerTokenScopeSetAnyOf: 403 INSUFFICIENT_SCOPE with the
// insufficient_scope challenge when the token satisfies none of the ability's scope sets, and
// 401 ACCESS_TOKEN_REQUIRED with challenges carrying no error parameter when no bearer credential
// was presented (#1131).
//
// An unknown or empty ability has no scope sets and panics at registration, failing closed at
// startup.
func (m *BearerToken) RequireAbility(ability abilities.Ability) func(http.Handler) http.Handler {
	sets := abilities.ScopeSets(ability)
	if len(sets) == 0 {
		panic("RequireAbility was given unknown ability " + ability.String())
	}
	return m.RequireBearerTokenScopeSetAnyOf(sets)
}

// RequireAbilityWhen requires a bearer token satisfying ability whenever predicate(r) returns true,
// and passes the request through unchanged otherwise. Used when a route's query parameters ask for
// data guarded by a narrower ability than the route's base gate (such as user search marks
// requiring users.access.read, #1131 decision 8).
func (m *BearerToken) RequireAbilityWhen(ability abilities.Ability, predicate func(*http.Request) bool) func(http.Handler) http.Handler {
	gate := m.RequireAbility(ability)
	return func(next http.Handler) http.Handler {
		guarded := gate(next)
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if predicate(r) {
				guarded.ServeHTTP(w, r)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// RequireBearerTokenScopeSetAnyOf requires a bearer token carrying EVERY scope of at least one of
// requiredScopeSets: OR over the sets, AND within each.
//
// It backs RequireAbility for abilities that accept single scopes and scope pairs alike, such as
// users.export (admin-read, manage, or any of the four pairs joining a user reader with an
// audit-log reader) and roles.write (manage, manage-roles, or manage-users together with
// manage-clients) (#781 decision 1, #1116 decision 13, #1131 decision 4). A token reaching no set
// is refused 403 INSUFFICIENT_SCOPE with the insufficient_scope challenge, and a request with no
// token is the same 401 with no error in its challenges.
//
// An empty set, or none at all, would admit every token, so building the guard with one panics:
// it is a wiring fault in routes.go, found when the server starts.
func (m *BearerToken) RequireBearerTokenScopeSetAnyOf(requiredScopeSets [][]string) func(http.Handler) http.Handler {
	if len(requiredScopeSets) == 0 {
		panic("RequireBearerTokenScopeSetAnyOf needs at least one set of scopes")
	}
	for _, set := range requiredScopeSets {
		if len(set) == 0 {
			panic("RequireBearerTokenScopeSetAnyOf was given an empty set of scopes, which every token holds")
		}
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			jwtToken, ok := reqctx.BearerTokenFrom(r.Context())
			if !ok {
				m.refusals.missing(w, r)
				return
			}

			if !holdsEveryScopeOfASet(jwtToken, requiredScopeSets) {
				m.refusals.forbidden(w, r, "INSUFFICIENT_SCOPE", "Insufficient scope.", schemesOf(r.Context()))
				return
			}

			next.ServeHTTP(w, r.WithContext(reqctx.WithValidatedToken(r.Context(), jwtToken)))
		})
	}
}

// holdsEveryScopeOfASet reports whether the token carries every scope of at least one set.
func holdsEveryScopeOfASet(jwtToken oauth.JWTToken, sets [][]string) bool {
	for _, set := range sets {
		holdsAll := true
		for _, scope := range set {
			if !jwtToken.HasScope(scope) {
				holdsAll = false
				break
			}
		}
		if holdsAll {
			return true
		}
	}
	return false
}
