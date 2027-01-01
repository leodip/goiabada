package authflow

import (
	"github.com/leodip/goiabada/authserver/internal/ceremony"
	"github.com/leodip/goiabada/authserver/internal/oidc"
	"github.com/leodip/goiabada/authserver/internal/protocolvalidation"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/signinmethods"
	"github.com/leodip/goiabada/authserver/internal/urlmatch"
	"github.com/leodip/goiabada/core/loopback"
)

// issuanceFact is a fact decideIssuance needs and has not been given. Issuance.Run loads it and asks
// again.
type issuanceFact int

const (
	// issuanceFactNone means the answer is decided.
	issuanceFactNone issuanceFact = iota
	// issuanceFactRegistration is the client's registered redirect URIs, none for a missing client, and
	// whether it is enabled.
	issuanceFactRegistration
	// issuanceFactFlows is which authorization flows the client may use.
	issuanceFactFlows
	// issuanceFactUser is the ceremony's user, or none.
	issuanceFactUser
	// issuanceFactSession is the session the request's identifier names, or none.
	issuanceFactSession
	// issuanceFactSessionValidity is whether that session is valid, max_age not applied.
	issuanceFactSessionValidity
	// issuanceFactRememberedBrowser is whether a marked optional grant still satisfies the shared
	// remembered-browser policy (PurposeIssueBoundSkip or PurposeReuse) with a presented cookie.
	issuanceFactRememberedBrowser
	// issuanceFactEffectiveScope is the scope to be issued narrowed to what the user holds.
	issuanceFactEffectiveScope
)

// issuanceOutcome is what /auth/issue does with a ceremony.
type issuanceOutcome int

const (
	// issuanceUndecided is returned beside a fact still to load.
	issuanceUndecided issuanceOutcome = iota
	// issuanceRefuseUnregisteredRedirect renders the refusal page: the redirect URI is no longer
	// registered on the client.
	issuanceRefuseUnregisteredRedirect
	// issuanceRefuseInsecureRedirect renders the same refusal page: the redirect URI is plain http
	// off the loopback interface, registered before intake refused the shape.
	issuanceRefuseInsecureRedirect
	// issuanceRefuseClientDisabled renders the refusal page /auth/authorize renders for a disabled client.
	issuanceRefuseClientDisabled
	// issuanceRefuseImplicitDisabled answers unauthorized_client: the ceremony is an implicit one and the
	// client may no longer use the implicit grant.
	issuanceRefuseImplicitDisabled
	// issuanceRefuseImplicitAccessTokenDPoPRequired answers unauthorized_client: the ceremony would
	// return an access token in the redirect, and the client requires DPoP (#42 decision 13).
	issuanceRefuseImplicitAccessTokenDPoPRequired
	// issuanceRefuseCodeDisabled answers unauthorized_client: the ceremony is a code one and the client
	// may no longer use the authorization code flow.
	issuanceRefuseCodeDisabled
	// issuanceRefuseAdministrativeScope answers invalid_scope: the scope to be issued names an
	// administrative scope the client may no longer request.
	issuanceRefuseAdministrativeScope
	// issuanceRefuseUnusablePolicy refuses issuance when the active deployment sign-in method policy
	// has an empty usable primary list at level 1 or level 2: prompt=none redirects with
	// server_error (without showing a page), and interactive ceremonies return ErrUnusablePolicy
	// for a generic 500 error page (#1110 decision 2).
	issuanceRefuseUnusablePolicy
	// issuanceRefuseHintMismatch answers login_required: the user is not the id_token_hint's.
	issuanceRefuseHintMismatch
	// issuanceRefuseUnusableSession is refuseUnusableSession, for sessionShape.
	issuanceRefuseUnusableSession
	// issuanceUserMissing answers 500: the ceremony's user no longer exists.
	issuanceUserMissing
	// issuanceRefuseUserDisabled answers access_denied: the ceremony's user has been disabled.
	issuanceRefuseUserDisabled
	// issuanceRefuseSecondProof means the second proof stopped fitting after adoption.
	issuanceRefuseSecondProof
	// issuanceRefuseRememberedBrowserDenied answers a marked optional grant whose remembered-browser
	// skip permission no longer holds (or an implicit request attempting an optional shortcut):
	// interactive ceremonies restart at level 1 and silent ceremonies answer interaction_required
	// ("Higher authentication level required") (#1172 decision 8).
	issuanceRefuseRememberedBrowserDenied
	// issuanceRefuseScopeDenied answers access_denied: the filtered scope to issue is empty or holds
	// only offline_access.
	issuanceRefuseScopeDenied
	// issuanceRefuseImplicitOpenIDNotConsented answers access_denied ("The user did not provide
	// consent"): the ceremony is an implicit one asking for an ID token (id_token, id_token token)
	// and the scope to issue does not include openid (#907, #903 decision 9).
	issuanceRefuseImplicitOpenIDNotConsented
	// issuanceIssueImplicit issues tokens for an implicit response type.
	issuanceIssueImplicit
	// issuanceIssueCode issues an authorization code.
	issuanceIssueCode
)

// issuanceAnswer is decideIssuance's answer.
type issuanceAnswer struct {
	outcome issuanceOutcome
	// sessionShape names the condition an issuanceRefuseUnusableSession answers.
	sessionShape sessionRefusalShape
}

// clientFlows is which authorization flows a client may use, each as the token endpoint reads it:
// the implicit grant through the client's override and else the global switch, the authorization
// code flow through the client's own flag. requiresDPoP is the client's "Require DPoP for token
// requests", which withholds the implicit grant's access token (#42 decision 13).
type clientFlows struct {
	implicit     bool
	code         bool
	requiresDPoP bool
}

// issuanceFacts is what decideIssuance decides from. The ceremony, request and policy fields
// (redirectURI, responseType, hintSubject, authStateGeneration, acrLevel, authMethods, registry,
// policySet, level1AuthCompleted, freshLevel1Method, freshLevel2Method) are set up front; every
// other fact (including level2Evidence) is unknown until Issuance.Run has loaded it, a nil pointer
// or a false loaded flag.
type issuanceFacts struct {
	redirectURI  string
	responseType string
	hintSubject  string
	// authStateGeneration is the generation the ceremony authenticated at, as its context holds it.
	authStateGeneration int64
	// level2Evidence is the ceremony's claimed level-2 proof, which stands only while the user
	// still holds a level-2 method at the recorded generation (#542, #1109 decision 6).
	level2Evidence signinmethods.Level2Evidence
	// sessionIdentifierPresent says the request resolved a session identifier.
	sessionIdentifierPresent bool
	// acrLevel and authMethods are the level the ceremony would issue and the methods it names, the
	// space-separated amr list, as its context holds them.
	acrLevel    record.ACRLevel
	authMethods string
	// registry decides whether acrLevel claims an unnamed level-2 factor and evaluates the active
	// policy; nil uses signinmethods.Default().
	registry *signinmethods.Registry
	// adoptedTarget is the requested level for a ceremony reusing an existing session.
	adoptedTarget record.ACRLevel
	// policySet, policyUsable, and policy hold the requesting client's effective policy resolved from
	// settings; when policySet is false (direct unit-test fixtures), decideIssuance defaults to
	// registry.DefaultPolicy().
	policySet           bool
	policyUsable        bool
	policy              signinmethods.LevelPolicy
	level1AuthCompleted bool
	freshLevel1Method   string
	freshLevel2Method   string

	registrationLoaded     bool
	registeredRedirectURIs []string
	// clientEnabled is the client's enabled flag, false for a missing client, and is known with the
	// registration.
	clientEnabled bool
	// refusedAdministrativeScopes is the administrative scopes in the scope the issuer would read
	// that the client may not request, none when it may, and is known with the registration (#499).
	refusedAdministrativeScopes []string
	// flows is nil until the client's flows have been loaded.
	flows *clientFlows
	// userLoaded is set once the user has been looked up; user is nil when there is none.
	userLoaded bool
	user       *record.User
	// sessionLoaded is set once the session has been looked up; the two after it are false when
	// there is none. sessionOwned is AuthContext.OwnsSession's answer for it.
	sessionLoaded            bool
	sessionPresent           bool
	sessionOwned             bool
	sessionValid             *bool
	rememberedBrowserAllowed *bool
	effectiveScope           *string
}

// decideIssuance decides what /auth/issue does with a ceremony ready to issue, or names the next
// fact it needs to decide that. The checks run in a fixed order and the first that fails is the
// answer, so each fact is asked for only once every check before it has passed:
//
//  1. The redirect URI the ceremony would be answered at is still registered on the client (#241).
//     It is first because every later refusal answers the client by redirect, and a redirect to a
//     callback the operator has removed navigates the browser to that host on a refused request, the
//     harm RFC 9700 section 4.11.2 describes. A missing client has no registrations. Loopback port
//     flexibility (RFC 8252 section 7.3) is the caller's to compute, per urlmatch's package contract
//     (#41), and applies only to the exact response type "code" (IsCodeOnly), so a stored "code code"
//     or "code foo" buys no arbitrary port (#244). Ahead of it, the redirect URI is not plain http
//     off the loopback interface: /auth/authorize refuses such a request, and a ceremony it validated
//     before that refusal existed is stopped here, before anything is minted, on the same page (RFC
//     9700 section 2.6, #590). It names the scheme, so it outranks the client's state.
//  2. The client is still enabled and still allowed the flow the ceremony is for (#197), read as at
//     /auth/authorize: the implicit grant through the client's override and else the global switch.
//     A disabled client is refused on the page /auth/authorize renders for one, never by redirect,
//     because answering the client is what disabling it stops; a flow switched off is
//     unauthorized_client by redirect, as the token endpoint answers it, and so is an implicit
//     ceremony that would return an access token for a client that now requires DPoP (#42 decision
//     13). Last of the client's checks,
//     the scope to be issued names no administrative scope the client may not request, answered
//     invalid_scope by redirect (#499 decision 6). None of these reads the hint, the session or the
//     user.
//  3. An id_token_hint names the ceremony's user. OIDC Core 1.0 section 3.1.2.2: "The Authorization
//     Server MUST NOT reply with an ID Token or Access Token for a different user, even if they have
//     an active session with the Authorization Server." A user who no longer exists is not the
//     hint's either. Completion asks this before it binds anything (#535); this check stays as the
//     last line.
//  4. The ceremony may bind a grant to the browser's session: it exists (#129 decision 6), is the
//     ceremony user's (#133), and is valid (#241), for both flows. An empty identifier is the gone
//     shape: middleware.SessionIdentifier puts an identifier on the request only when its row exists,
//     and a code bound to no session would yield an offline refresh token that outlives a terminated
//     session; implicit tokens bound to none could be ended by no termination (#197). Validity is
//     checked without max_age, which bounds the authentication and was applied at /auth/completed.
//     Both issuers take the session row again in their transactions, which closes the gap between
//     this read and the write (#139).
//  5. The user still exists (a 500 if not), is still enabled (access_denied), and the credential the
//     ceremony authenticated with is still current: the user's authentication generation is the
//     ceremony's, the comparison the token endpoint makes at redemption (#197, #106). Any freshly
//     proved method must still be accepted by the active policy (sessionFreshProofDisallowed), a
//     required second proof on a session-backed ceremony must remain allowed
//     (issuanceRefuseSecondProof), a ceremony whose methods name a one-time code needs the
//     authenticator it came from to still be the user's (#542 decision 1), and the ceremony's level
//     claims no second factor its methods do not name
//     (signinmethods.Registry.LevelClaimsUnnamedFactor): such a level was never earned, whatever wrote it, and the
//     sign-in that starts over owes every factor its level needs (#199 decisions 6 and 7). A moved
//     generation, a disallowed fresh proof, a removed authenticator or an unearned level is an
//     unusable session. For a marked optional ceremony, remembered-browser permission must also
//     still stand (issuanceRefuseRememberedBrowserDenied).
//  6. The user holds at least one of the scopes to be issued other than offline_access, filtered
//     against the live permissions just before anything is minted (#241, #903). The
//     authorization_code grant never consults the permission checker, so this is the last live
//     check a code gets. It comes after the binding check, so a ceremony about to be restarted
//     pays none of it. After it, an implicit ceremony asking for an ID token (id_token, id_token
//     token) must still have openid in the scope to issue, else it is refused as a declined consent
//     without signing anything (#907, #903 decision 9).
func decideIssuance(f issuanceFacts) (issuanceAnswer, issuanceFact) {
	decided := func(outcome issuanceOutcome) (issuanceAnswer, issuanceFact) {
		return issuanceAnswer{outcome: outcome}, issuanceFactNone
	}

	if !f.registrationLoaded {
		return issuanceAnswer{}, issuanceFactRegistration
	}
	if loopback.IsPlainHTTPOff(f.redirectURI) {
		return decided(issuanceRefuseInsecureRedirect)
	}
	rtInfo := protocolvalidation.ParseResponseType(f.responseType)
	allowLoopbackPortFlexibility := rtInfo.IsCodeOnly()
	if !urlmatch.RedirectURIIsRegistered(f.registeredRedirectURIs, f.redirectURI, allowLoopbackPortFlexibility) {
		return decided(issuanceRefuseUnregisteredRedirect)
	}

	if !f.clientEnabled {
		return decided(issuanceRefuseClientDisabled)
	}
	isImplicitFlow := rtInfo.IsImplicitFlow()
	if f.flows == nil {
		return issuanceAnswer{}, issuanceFactFlows
	}
	if isImplicitFlow && !f.flows.implicit {
		return decided(issuanceRefuseImplicitDisabled)
	}
	if isImplicitFlow && rtInfo.HasToken && f.flows.requiresDPoP {
		return decided(issuanceRefuseImplicitAccessTokenDPoPRequired)
	}
	if !isImplicitFlow && !f.flows.code {
		return decided(issuanceRefuseCodeDisabled)
	}
	if len(f.refusedAdministrativeScopes) > 0 {
		return decided(issuanceRefuseAdministrativeScope)
	}
	if f.policySet && !f.policyUsable {
		return decided(issuanceRefuseUnusablePolicy)
	}

	if f.hintSubject != "" {
		if !f.userLoaded {
			return issuanceAnswer{}, issuanceFactUser
		}
		if f.user == nil || f.user.Subject != f.hintSubject {
			return decided(issuanceRefuseHintMismatch)
		}
	}

	if f.sessionIdentifierPresent && !f.sessionLoaded {
		return issuanceAnswer{}, issuanceFactSession
	}
	if f.sessionValid == nil {
		return issuanceAnswer{}, issuanceFactSessionValidity
	}
	mayBind := f.sessionOwned && *f.sessionValid
	if !mayBind {
		// The three shapes are mutually exclusive by construction: a row that is absent cannot be
		// foreign, and a foreign one is refused on ownership before its clock is read.
		shape := sessionGone
		switch {
		case f.sessionPresent && !f.sessionOwned:
			shape = sessionForeign
		case f.sessionPresent && !*f.sessionValid:
			shape = sessionExpired
		}
		return issuanceAnswer{outcome: issuanceRefuseUnusableSession, sessionShape: shape}, issuanceFactNone
	}

	if !f.userLoaded {
		return issuanceAnswer{}, issuanceFactUser
	}
	if f.user == nil {
		return decided(issuanceUserMissing)
	}
	if !f.user.Enabled {
		return decided(issuanceRefuseUserDisabled)
	}
	if f.user.AuthStateGeneration != f.authStateGeneration {
		return issuanceAnswer{outcome: issuanceRefuseUnusableSession, sessionShape: sessionGenerationStale}, issuanceFactNone
	}
	registry := f.registry
	if registry == nil {
		registry = signinmethods.Default()
	}
	activePolicy := registry.DefaultPolicy()
	if f.policySet {
		activePolicy = f.policy
	}
	if f.adoptedTarget != "" {
		if !registry.FreshLevel1ProofAllowed(activePolicy, "", f.authMethods, f.user) {
			return issuanceAnswer{outcome: issuanceRefuseUnusableSession, sessionShape: sessionFreshProofDisallowed}, issuanceFactNone
		}
		if ceremony.MissingSecondProof(registry, activePolicy, f.adoptedTarget, f.authMethods, f.user) {
			return decided(issuanceRefuseSecondProof)
		}
		if ceremony.AcceptedSessionMethods(registry, activePolicy, f.authMethods, f.user) != f.authMethods {
			return issuanceAnswer{outcome: issuanceRefuseUnusableSession, sessionShape: sessionFreshProofDisallowed}, issuanceFactNone
		}
	}
	if !f.level2Evidence.StandsForWithPolicy(registry, activePolicy, f.user) {
		return issuanceAnswer{outcome: issuanceRefuseUnusableSession, sessionShape: sessionLevel2EvidenceStale}, issuanceFactNone
	}
	if !checkFreshProofAllowedFields(registry, activePolicy, f.level1AuthCompleted, f.freshLevel1Method, f.freshLevel2Method, f.authMethods, f.user) {
		return issuanceAnswer{outcome: issuanceRefuseUnusableSession, sessionShape: sessionFreshProofDisallowed}, issuanceFactNone
	}
	if registry.LevelClaimsUnnamedFactor(f.acrLevel, f.authMethods) {
		return issuanceAnswer{outcome: issuanceRefuseUnusableSession, sessionShape: sessionLevelUnearned}, issuanceFactNone
	}
	// A lower target can inherit a mandatory ACR. If a dual-level proof
	// lost its level-2 placement since completion, that ACR is stale.
	if f.adoptedTarget != "" && f.acrLevel == record.ACRLevel2Mandatory && f.adoptedTarget != f.acrLevel &&
		ceremony.MissingSecondProof(registry, activePolicy, f.acrLevel, f.authMethods, f.user) {
		return issuanceAnswer{outcome: issuanceRefuseUnusableSession, sessionShape: sessionFreshProofDisallowed}, issuanceFactNone
	}

	if isMarkedOptionalGrant(f.acrLevel, f.authMethods) {
		if isImplicitFlow {
			return decided(issuanceRefuseRememberedBrowserDenied)
		}
		if f.rememberedBrowserAllowed == nil {
			return issuanceAnswer{}, issuanceFactRememberedBrowser
		}
		if !*f.rememberedBrowserAllowed {
			return decided(issuanceRefuseRememberedBrowserDenied)
		}
	}

	if f.effectiveScope == nil {
		return issuanceAnswer{}, issuanceFactEffectiveScope
	}
	if oidc.ScopeGrantsNothing(*f.effectiveScope) {
		return decided(issuanceRefuseScopeDenied)
	}
	if isImplicitFlow && rtInfo.HasIDToken && !oidc.HasOpenIDScope(*f.effectiveScope) {
		return decided(issuanceRefuseImplicitOpenIDNotConsented)
	}

	if isImplicitFlow {
		return decided(issuanceIssueImplicit)
	}
	return decided(issuanceIssueCode)
}

// sessionRefusalShape names which condition refuseUnusableSession answers: conditions on the
// session backing a ceremony (mutually exclusive by construction) and conditions on what it
// authenticated with (reached only after the session checks pass).
type sessionRefusalShape int

const (
	// sessionGone is a session identifier with no row behind it, or none. What removed the row, a
	// termination, a logout or either reaper, cannot be told from here and is not asked (#139
	// decision 9).
	sessionGone sessionRefusalShape = iota
	// sessionForeign is a row that belongs to a different user than the ceremony's (#133).
	sessionForeign
	// sessionExpired is a row that is owned and is outside its idle timeout or its maximum lifetime
	// (#241).
	sessionExpired
	// sessionGenerationStale is a session that is fine and a credential that is not: the user's
	// authentication generation has moved on since the ceremony authenticated, by a password change
	// or a revocation, so whoever signs in next must prove it again (#197, #106).
	sessionGenerationStale
	// sessionLevel2EvidenceStale is a ceremony whose methods name a level-2 proof from a credential
	// the user no longer holds at that generation. A removal lowers the user's sessions, and a code
	// issued here would carry the removed credential past that lowering (#542 decision 1, #1109
	// decision 6).
	sessionLevel2EvidenceStale
	// sessionLevelUnearned is a ceremony whose level claims a second factor its methods do not name
	// (signinmethods.Registry.LevelClaimsUnnamedFactor). No release since 1.7.0 is known to write one; a code
	// issued here would carry the false level into a grant, and every refresh would copy it (#199).
	sessionLevelUnearned
	// sessionInvalid is a session that failed ownership, timeout, or generation checks during the
	// locked code-issuance recheck (#1172 decision 8).
	sessionInvalid
	// sessionFreshProofDisallowed is a ceremony carrying a fresh level-1 or level-2 proof whose
	// method is no longer accepted under the active deployment policy (#1110 decision 1).
	sessionFreshProofDisallowed
)

func isMarkedOptionalGrant(acrLevel record.ACRLevel, authMethods string) bool {
	return acrLevel == record.ACRLevel2Optional && ceremony.HasRememberedBrowserMethod(authMethods)
}
