package middleware

import (
	"log/slog"
	"net/http"
	"time"

	"github.com/leodip/goiabada/authserver/internal/authproof"
	"github.com/leodip/goiabada/authserver/internal/oidc"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/core/oauth"
)

const (
	// stepUpErrorDescription is the English error_description carried in both the WWW-Authenticate
	// challenge and the JSON body on every RFC 9470 step-up refusal (#782 decision 1, #1171
	// decision 2).
	stepUpErrorDescription = "This endpoint requires a more recent sign-in, or a stronger one."
	// stepUpDefaultMaxAge is the max_age parameter advertised in the RFC 9470 challenge by
	// RequireNoRememberedBrowser so clients request fresh replacement proof (#1171 decision 2).
	stepUpDefaultMaxAge = 300 * time.Second
)

// RequireNoRememberedBrowser is the reusable AMR step-up guard (#1171 decision 2): it inspects
// only the verified access token's amr claim and challenges a grant that carries
// oidc.AMRRememberedBrowser or a malformed amr value with RFC 9470 section 3's 401
// insufficient_user_authentication naming urn:goiabada:level2_optional and 300 seconds.
//
// Unlike RequireRecentAuthentication, it imposes no age limit and no ACR floor, so machine grants
// (no amr), ordinary optional pwd grants, real otp and recovery_code grants, and long editing
// sessions pass untouched.
func (m *BearerToken) RequireNoRememberedBrowser() func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			jwtToken, ok := reqctx.BearerTokenFrom(r.Context())
			if !ok {
				m.refusals.missing(w, r)
				return
			}

			amr, amrMalformed := authproof.ParseAMRClaim(jwtToken.Claims)
			if !authproof.SatisfiesNoRememberedBrowser(amr, amrMalformed) {
				remembered, malformed := authproof.CheckAMR(amr, amrMalformed)
				slog.WarnContext(r.Context(), "rejecting bearer token: its sign-in used a remembered browser or carries malformed amr",
					"remembered_browser", remembered, "amr_malformed", malformed)
				m.refusals.insufficientUserAuthentication(w, r,
					stepUpErrorDescription, record.ACRLevel2Optional.String(), stepUpDefaultMaxAge,
					schemesOf(r.Context()))
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}

// RequireRecentAuthentication is the step-up route guard of RFC 9470: it admits only an access
// token whose sign-in is at most maxAge old, at least at minimum, and neither marked
// oidc.AMRRememberedBrowser nor carrying a malformed amr claim, and answers any other with section
// 3's challenge, 401 insufficient_user_authentication naming minimum as acr_values and maxAge as
// max_age, so the client knows what to sign the user in with. The account download mounts it with
// 300 seconds and urn:goiabada:level2_optional (#782 decision 1, #1171 decision 2); the guard takes
// both as parameters so a later operation can put it in front of itself with its own.
//
// The age is the token's auth_time against now: every user access token carries its sign-in's
// auth_time, and a refresh keeps it, so a refreshed token is as old as the sign-in it came from. A
// sign-in exactly maxAge old passes. The level is the token's acr, compared by the server's own
// ordering of the three levels. The amr check rejects oidc.AMRRememberedBrowser anywhere in amr
// (even beside otp or mfa) and any present null, non-array or non-string amr member, while an
// absent amr or a string array without that element adds no restriction. The guard fails closed: a
// token with no auth_time, one that is not a whole number of seconds, an acr it does not know, or
// a malformed amr, is refused, since a guard that establishes recency and strength must not pass
// what it cannot read. Every refusal names both parameters, whichever was short, so the client
// signs in once and meets both.
//
// It reads the token JWTAuthorizationHeaderToContext stored, after RequireValidSession has judged
// it live, and is mounted after RequireTrustedFirstPartyClient and RefuseAdministratorAccountAPI
// on Tier-2b Account API routes, so another client's or an administrator's token gets the client
// or administrator refusal and is never asked to sign the user in again. now is the clock, read
// on every request. The sentence is English, as every bearer refusal is.
func (m *BearerToken) RequireRecentAuthentication(maxAge time.Duration, minimum record.ACRLevel,
	now func() time.Time) func(http.Handler) http.Handler {

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// Mirrors RequireBearerTokenScopeAnyOf, so this guard adds no response shape of its
			// own for the "no token" case.
			jwtToken, ok := reqctx.BearerTokenFrom(r.Context())
			if !ok {
				m.refusals.missing(w, r)
				return
			}

			authTime, readable := jwtToken.IntClaim("auth_time")
			amr, amrMalformed := authproof.ParseAMRClaim(jwtToken.Claims)
			acr := record.ACRLevel(jwtToken.StringClaim("acr"))
			eval := authproof.EvaluateRecentAuthentication(authproof.Proof{
				AuthTime:      authTime,
				AuthTimeValid: readable,
				ACR:           acr,
				AMR:           amr,
				AMRMalformed:  amrMalformed,
			}, now(), maxAge, minimum)
			if !eval.Satisfied {
				slog.WarnContext(r.Context(), "rejecting bearer token: its sign-in is too old or too weak for the route",
					"auth_time_readable", readable, "recent", eval.Recent, "acr", jwtToken.StringClaim("acr"),
					"remembered_browser", eval.RememberedBrowser, "amr_malformed", eval.AMRMalformed)
				m.refusals.insufficientUserAuthentication(w, r,
					stepUpErrorDescription, minimum.String(), maxAge,
					schemesOf(r.Context()))
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}

// RequireAdminVerification runs after liveness and ability checks. Machine grants
// have no user proof. Malformed claims still fail on every previously guarded route.
func (m *BearerToken) RequireAdminVerification(guarded, selective bool, now func() time.Time) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			settings, ok := reqctx.SettingsFrom(r.Context())
			if !ok {
				m.refusals.internalError(w, r, reqctx.ErrNoSettings, "")
				return
			}
			token, ok := reqctx.BearerTokenFrom(r.Context())
			if !ok {
				m.refusals.missing(w, r)
				return
			}
			_, malformed := authproof.CheckAMRClaim(token.Claims)
			entry := settings.AdminVerification == record.AdminVerifyAtEntry
			if (guarded && malformed) || ((entry || selective) && AdminVerificationDue(r, now())) {
				ChallengeAdminVerification(w, r)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// AdminVerificationDue is also used for operations whose sensitivity depends on
// the target. Only a real factor satisfies an enrolled administrator's proof.
func AdminVerificationDue(r *http.Request, now time.Time) bool {
	settings, ok := reqctx.SettingsFrom(r.Context())
	if !ok || settings.AdminVerification == record.AdminTrust {
		return false
	}
	token, ok := reqctx.BearerTokenFrom(r.Context())
	if !ok {
		return false
	}
	if _, user := reqctx.ActingUserIDFrom(r.Context()); !user {
		return false
	}
	remembered, malformed := authproof.CheckAMRClaim(token.Claims)
	if remembered || malformed {
		return true
	}
	if reqctx.ActingUserOTP(r.Context()) && !token.HasAuthMethod(oidc.AuthMethodOTP.String()) && !token.HasAuthMethod(oidc.AuthMethodRecoveryCode.String()) {
		return true
	}
	return settings.AdminVerification == record.AdminSelective &&
		(!token.HasAuthMethod(oidc.AuthMethodPassword.String()) || !token.WithinAdminVerificationWindow(now))
}

func ChallengeAdminVerification(w http.ResponseWriter, r *http.Request) {
	age := stepUpDefaultMaxAge
	if settings, ok := reqctx.SettingsFrom(r.Context()); ok && settings.AdminVerification == record.AdminSelective {
		// RFC 9470 max_age is inclusive. The window is open only before minute 30.
		age = oauth.AdminVerificationWindow - time.Second
	}
	apiBearerRefusals{}.insufficientUserAuthentication(w, r, stepUpErrorDescription, record.ACRLevel2Optional.String(), age, schemesOf(r.Context()))
}
