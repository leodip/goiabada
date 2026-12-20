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
	"github.com/leodip/goiabada/core/errs"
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
				refuseInsufficientScope(w, r, m.refusals)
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

			if !liveness.IsUserBoundToken(jwtToken) {
				refuseUserContextRequired(w, r, m.refusals, jwtToken)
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

			if verdict.Live() {
				// The user and client the check found are the ones whose token made the request:
				// the audit logger records the user as logged_in_user_id (a client credentials
				// token has none; #780 decision 2), and /userinfo filters role claims against the
				// verified client id (#1119 decision 4).
				ctx := r.Context()
				if verdict.User != nil {
					ctx = reqctx.WithActingUserID(ctx, verdict.User.ID)
					ctx = reqctx.WithActingUserOTP(ctx, verdict.User.OTPEnabled)
					if verdict.UserPermissionScopesLoaded {
						ctx = reqctx.WithActingUserIsAdministrator(ctx, verdict.UserIsAdministrator)
					}
				}
				if verdict.Client != nil {
					ctx = reqctx.WithValidatedClientID(ctx, verdict.Client.ID)
					ctx = reqctx.WithValidatedClientTrustedFirstParty(ctx, verdict.Client.IsTrustedFirstParty())
				}
				next.ServeHTTP(w, r.WithContext(ctx))
				return
			}
			refuseAccessTokenVerdict(w, r, m.refusals, jwtToken, verdict)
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
// whatever else the token carries. It guards POST /api/v1/sessions/verification-policy (#1171,
// #1278).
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

// RequireTrustedFirstPartyClient admits only an access token whose live issuing client (resolved
// per request by RequireValidSession / liveness.AccessToken) has TrustedFirstParty enabled (#1278).
// Disabling the switch revokes Tier-2 Account API access immediately on already-issued tokens.
//
// The refusal is 403 CLIENT_NOT_ALLOWED with RFC 6750 section 3.1's insufficient_scope challenge.
func (m *BearerToken) RequireTrustedFirstPartyClient() func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			jwtToken, ok := reqctx.BearerTokenFrom(r.Context())
			if !ok {
				m.refusals.missing(w, r)
				return
			}

			trusted, loaded := reqctx.ValidatedClientTrustedFirstPartyFrom(r.Context())
			if !loaded || !trusted {
				slog.WarnContext(r.Context(), "rejecting bearer token: issuing client is not a trusted first-party client",
					"client_id", jwtToken.StringClaim("client_id"))
				m.refusals.forbidden(w, r, "CLIENT_NOT_ALLOWED",
					"This endpoint accepts only access tokens issued to a trusted first-party client.", schemesOf(r.Context()))
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}

// RefuseAdministratorAccountAPI refuses any Tier-2 Account API call whenever the acting user holds
// any administrative permission (directly, through a role, or through a group), as established from
// live permission scopes by RequireValidSession / liveness.AccessToken (#1278).
//
// It answers 403 ADMIN_ACCOUNT_NOT_ALLOWED (distinct from CLIENT_NOT_ALLOWED) so a Trusted
// First-Party app can direct administrators to authserver's single-card account screens. If mounted
// without RequireValidSession populating the administrator flag (a wiring fault), it fails closed
// with 500.
func (m *BearerToken) RefuseAdministratorAccountAPI() func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			jwtToken, ok := reqctx.BearerTokenFrom(r.Context())
			if !ok {
				m.refusals.missing(w, r)
				return
			}

			isAdmin, loaded := reqctx.ActingUserIsAdministratorFrom(r.Context())
			if !loaded {
				m.refusals.internalError(w, r, errs.New("administrator status not loaded on request context"), "")
				return
			}
			if isAdmin {
				attrs := []any{"client_id", jwtToken.StringClaim("client_id")}
				if userID, hasUser := reqctx.ActingUserIDFrom(r.Context()); hasUser {
					attrs = append(attrs, "user_id", userID)
				}
				slog.WarnContext(r.Context(), "rejecting bearer token: administrator accounts cannot call tier-2 account api endpoints", attrs...)
				m.refusals.forbidden(w, r, "ADMIN_ACCOUNT_NOT_ALLOWED",
					"Administrator accounts cannot use this Account API endpoint. Manage this setting directly on the auth server.", schemesOf(r.Context()))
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
				refuseInsufficientScope(w, r, m.refusals)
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

// RefuseAPIInvalidToken logs and answers a 401 INVALID_TOKEN refusal on /api/v1/* with the same
// envelope, WWW-Authenticate Bearer/DPoP challenge and Warn record JWTAuthorizationHeaderToContext
// writes for an expired or otherwise invalid token (#1170 decision 3).
func RefuseAPIInvalidToken(w http.ResponseWriter, r *http.Request, err error) {
	slog.WarnContext(r.Context(), "rejecting bearer token: the token did not validate", "error", err)
	apiBearerRefusals{}.invalidToken(w, r, invalidTokenDescription, schemesOf(r.Context()))
}

// RefuseAPIAccessTokenVerdict logs and answers a non-live liveness.Verdict on /api/v1/* with the
// same 401 INVALID_TOKEN envelope, WWW-Authenticate Bearer/DPoP challenges and Warn record
// RequireValidSession writes (#1170 decision 3). Callers that re-evaluate live token authority
// inside a write transaction via liveness.AccessTokenTx call this after the transaction rolls back
// so no response or log is emitted inside a retryable transaction body.
func RefuseAPIAccessTokenVerdict(w http.ResponseWriter, r *http.Request, jwtToken oauth.JWTToken, verdict liveness.Verdict) {
	refuseAccessTokenVerdict(w, r, apiBearerRefusals{}, jwtToken, verdict)
}

// RefuseAPIUserContextRequired logs and answers a 403 USER_CONTEXT_REQUIRED refusal on /api/v1/*
// with the same envelope, WWW-Authenticate Bearer/DPoP challenge and Warn record
// RequireUserBoundToken writes (#1170 decision 3).
func RefuseAPIUserContextRequired(w http.ResponseWriter, r *http.Request, jwtToken oauth.JWTToken) {
	refuseUserContextRequired(w, r, apiBearerRefusals{}, jwtToken)
}

// RefuseAPIInsufficientScope answers a 403 INSUFFICIENT_SCOPE refusal on /api/v1/* with the same
// envelope and WWW-Authenticate Bearer/DPoP challenge RequireBearerTokenScope and RequireAbility
// write (#1170 decision 3).
func RefuseAPIInsufficientScope(w http.ResponseWriter, r *http.Request) {
	refuseInsufficientScope(w, r, apiBearerRefusals{})
}

func refuseInsufficientScope(w http.ResponseWriter, r *http.Request, refusals bearerRefusals) {
	refusals.forbidden(w, r, "INSUFFICIENT_SCOPE", "Insufficient scope.", schemesOf(r.Context()))
}

func refuseUserContextRequired(w http.ResponseWriter, r *http.Request, refusals bearerRefusals, jwtToken oauth.JWTToken) {
	slog.WarnContext(r.Context(), "rejecting bearer token on a user-context endpoint: no auth_time claim, so the token was not issued for a user",
		"sub", jwtToken.StringClaim("sub"))
	// RFC 6750 §3.1 defines only invalid_request, invalid_token and
	// insufficient_scope, none of which means "wrong token type". forbidden
	// maps every bearer 403 to insufficient_scope, which keeps the
	// WWW-Authenticate header conformant; on the API the JSON ErrorCode carries the
	// precise reason, which is how every other guard in this file distinguishes its cases.
	refusals.forbidden(w, r, "USER_CONTEXT_REQUIRED",
		"This endpoint requires an access token issued for a user. Tokens obtained through the client credentials grant are not accepted.", schemesOf(r.Context()))
}

// refuseAccessTokenVerdict logs and answers every non-live liveness.Verdict for RequireValidSession
// and RefuseAPIAccessTokenVerdict alike. Token, client, grant, jti, renamed-permission, flow and
// permission refusals answer invalidTokenDescription directly, and BlankSubject and SessionExpired
// answer their own descriptions; the remaining user and session refusals (and any unexpected
// refusal value, failing closed) share "Session has been terminated".
func refuseAccessTokenVerdict(w http.ResponseWriter, r *http.Request, refusals bearerRefusals, jwtToken oauth.JWTToken, verdict liveness.Verdict) {
	sid := verdict.SessionIdentifier
	clientIdentifier := jwtToken.StringClaim("client_id")
	if verdict.Client != nil {
		clientIdentifier = verdict.Client.ClientIdentifier
	}
	switch verdict.Refusal {
	case liveness.NotAnAccessTokenHeader:
		slog.WarnContext(r.Context(), "rejecting bearer token: the header's typ is not at+jwt",
			"typ", jwtToken.Header["typ"])
		refusals.invalidToken(w, r, invalidTokenDescription, schemesOf(r.Context()))
		return
	case liveness.ForeignIssuer:
		slog.WarnContext(r.Context(), "rejecting bearer token: iss is not the configured issuer",
			"iss", jwtToken.StringClaim("iss"))
		refusals.invalidToken(w, r, invalidTokenDescription, schemesOf(r.Context()))
		return
	case liveness.ClientNotFound:
		slog.WarnContext(r.Context(), "rejecting bearer token: client_id does not resolve to a client",
			"client_id", jwtToken.StringClaim("client_id"))
		refusals.invalidToken(w, r, invalidTokenDescription, schemesOf(r.Context()))
		return
	case liveness.ClientDisabled:
		slog.WarnContext(r.Context(), "rejecting bearer token: client is disabled",
			"client_id", clientIdentifier)
		refusals.invalidToken(w, r, invalidTokenDescription, schemesOf(r.Context()))
		return
	case liveness.GrantRevoked:
		slog.WarnContext(r.Context(), "rejecting bearer token: its grant has been revoked",
			"grant_id", jwtToken.StringClaim("grant_id"))
		refusals.invalidToken(w, r, invalidTokenDescription, schemesOf(r.Context()))
		return
	case liveness.AccessTokenRevoked:
		slog.WarnContext(r.Context(), "rejecting bearer token: it has been revoked",
			"jti", jwtToken.StringClaim("jti"))
		refusals.invalidToken(w, r, invalidTokenDescription, schemesOf(r.Context()))
		return
	case liveness.PermissionRenamed:
		if verdict.User != nil {
			slog.WarnContext(r.Context(), "rejecting bearer token: carries a renamed authserver permission from before the rename",
				"user_id", verdict.User.ID,
				"scope", verdict.Scope)
		} else {
			slog.WarnContext(r.Context(), "rejecting bearer token: carries a renamed authserver permission from before the rename",
				"client_identifier", clientIdentifier,
				"scope", verdict.Scope)
		}
		refusals.invalidToken(w, r, invalidTokenDescription, schemesOf(r.Context()))
		return
	case liveness.FlowDisabled:
		slog.WarnContext(r.Context(), "rejecting bearer token: issuing flow is disabled for client",
			"client_identifier", clientIdentifier,
			"flow", verdict.Flow)
		refusals.invalidToken(w, r, invalidTokenDescription, schemesOf(r.Context()))
		return
	case liveness.AdministrativeScopeNotAllowed:
		attrs := []any{"client_id", clientIdentifier}
		if verdict.User != nil {
			attrs = append(attrs, "user_id", verdict.User.ID)
		}
		attrs = append(attrs, "scope", verdict.Scope)
		slog.WarnContext(r.Context(), "rejecting bearer token: client is no longer allowed to request administrative scopes", attrs...)
		refusals.invalidToken(w, r, invalidTokenDescription, schemesOf(r.Context()))
		return
	case liveness.PermissionNotHeld:
		if verdict.User != nil {
			slog.WarnContext(r.Context(), "rejecting bearer token: user no longer holds permission",
				"user_id", verdict.User.ID,
				"scope", verdict.Scope)
		} else {
			slog.WarnContext(r.Context(), "rejecting bearer token: client no longer holds permission",
				"client_identifier", clientIdentifier,
				"scope", verdict.Scope)
		}
		refusals.invalidToken(w, r, invalidTokenDescription, schemesOf(r.Context()))
		return
	case liveness.BlankSubject:
		slog.WarnContext(r.Context(), "rejecting bearer token: user token has no sub claim")
		refusals.invalidToken(w, r, "Invalid token subject", schemesOf(r.Context()))
		return
	case liveness.UserNotFound:
		slog.WarnContext(r.Context(), "rejecting bearer token: subject does not resolve to a user")
	case liveness.UserDisabled:
		if verdict.User != nil {
			slog.WarnContext(r.Context(), "rejecting bearer token: user account is disabled", "user_id", verdict.User.ID)
		} else {
			slog.WarnContext(r.Context(), "rejecting bearer token: user account is disabled")
		}
	case liveness.TokenGenerationSuperseded:
		if verdict.User != nil {
			slog.WarnContext(r.Context(), "rejecting bearer token: superseded authentication generation",
				"user_id", verdict.User.ID)
		} else {
			slog.WarnContext(r.Context(), "rejecting bearer token: superseded authentication generation")
		}
	case liveness.SessionNotFound:
		slog.WarnContext(r.Context(), "rejecting bearer token: underlying user session has been terminated",
			"session_identifier", sid)
	case liveness.SessionOfAnotherUser:
		attrs := []any{"session_identifier", sid}
		if verdict.Session != nil {
			attrs = append(attrs, "session_id", verdict.Session.ID, "session_user_id", verdict.Session.UserID)
		}
		if verdict.User != nil {
			attrs = append(attrs, "user_id", verdict.User.ID)
		}
		slog.WarnContext(r.Context(), "rejecting bearer token: session belongs to a different user", attrs...)
	case liveness.SessionExpired:
		attrs := []any{"session_identifier", sid}
		if verdict.Session != nil {
			attrs = append(attrs, "session_id", verdict.Session.ID)
		}
		slog.WarnContext(r.Context(), "rejecting bearer token: underlying user session has expired", attrs...)
		refusals.invalidToken(w, r, "Session has expired", schemesOf(r.Context()))
		return
	case liveness.SessionGenerationSuperseded:
		attrs := []any{"session_identifier", sid}
		if verdict.Session != nil {
			attrs = append(attrs, "session_id", verdict.Session.ID)
		}
		if verdict.User != nil {
			attrs = append(attrs, "user_id", verdict.User.ID)
		}
		slog.WarnContext(r.Context(), "rejecting bearer token: session is on a superseded authentication generation", attrs...)
	default:
		slog.WarnContext(r.Context(), "rejecting bearer token: liveness check refused it", "refusal", int(verdict.Refusal))
	}
	refusals.invalidToken(w, r, "Session has been terminated", schemesOf(r.Context()))
}
