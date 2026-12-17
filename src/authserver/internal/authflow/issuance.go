package authflow

import (
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"time"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/ceremony"
	"github.com/leodip/goiabada/authserver/internal/issuance"
	"github.com/leodip/goiabada/authserver/internal/oidc"
	"github.com/leodip/goiabada/authserver/internal/protocolvalidation"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/rememberbrowser"
	"github.com/leodip/goiabada/authserver/internal/rememberedbrowser"
	"github.com/leodip/goiabada/authserver/internal/signinmethods"
	"github.com/leodip/goiabada/core/errs"
)

// issuanceDatabase is what Issuance reads before it issues: the client with its redirect URIs, the
// user and the browser's session. The session row taken before the write, and the transaction, are
// the issuers' (#139). data.Database satisfies it.
type issuanceDatabase interface {
	ClientLoadRedirectURIs(ctx context.Context, tx *sql.Tx, client *record.Client) error
	GetClientByClientIdentifier(ctx context.Context, tx *sql.Tx, clientIdentifier string) (*record.Client, error)
	GetUserByID(ctx context.Context, tx *sql.Tx, userID int64) (*record.User, error)
	GetUserSessionBySessionIdentifier(ctx context.Context, tx *sql.Tx, sessionIdentifier string) (*record.UserSession, error)
}

// codeIssuer writes an authorization code in a transaction of its own, which takes the session row
// before the insert (#139) and asks the ceremony's claim to a one-time code again under the user's
// row (#542). *issuance.CodeIssuer satisfies it.
type codeIssuer interface {
	IssueAuthCodeTx(ctx context.Context, input *issuance.CreateCodeInput) (*record.Code, error)
}

// implicitTokenIssuer signs the implicit grant's tokens in a transaction that takes the session row
// first (#197) and asks the claim to a one-time code again, as the code issuer does.
// *issuance.TokenIssuer satisfies it.
type implicitTokenIssuer interface {
	IssueImplicitTx(ctx context.Context, settings *record.Settings, input *issuance.ImplicitGrantInput,
		issueAccessToken bool, issueIDToken bool) (*issuance.ImplicitGrantResponse, error)
}

// issuedTokens counts the tokens issued by grant type. *tokenmetrics.Recorder satisfies it.
type issuedTokens interface {
	Issued(grantType oidc.GrantType)
}

// issuanceBrowser is every browser-session read and write Issuance makes: reading any presented
// remembered-browser cookie, the restart's save, and the clear that ends the ceremony. The
// handler's per-request adapter satisfies it.
type issuanceBrowser interface {
	stepTransitionBrowser
	ceremonyClearer
	ReadRememberedBrowserCookie() (rememberedbrowser.Secret, bool)
}

// Issuance is GET /auth/issue, reached once a ceremony is ready to issue (ready_to_issue_code). It
// checks again what may have changed while the ceremony sat on a step, then issues an authorization
// code or the implicit grant's tokens, bound to the browser's session. The route table builds one.
type Issuance struct {
	database        issuanceDatabase
	codes           codeIssuer
	tokens          implicitTokenIssuer
	sessions        sessionValidity
	scopes          scopeFilter
	auditLogger     auditLogger
	issuedTokens    issuedTokens
	rememberBrowser rememberbrowser.SignInPolicy
	registry        *signinmethods.Registry
	now             func() time.Time
}

// NewIssuance builds the operation over the database, the two issuers, the session validity check,
// the scope filter, the audit log, the token metrics, and the trusted remembered-browser policy it
// uses.
func NewIssuance(database issuanceDatabase, codes codeIssuer, tokens implicitTokenIssuer, sessions sessionValidity,
	scopes scopeFilter, auditLogger auditLogger, issuedTokens issuedTokens,
	rememberBrowser rememberbrowser.SignInPolicy) *Issuance {

	return &Issuance{
		database:        database,
		codes:           codes,
		tokens:          tokens,
		sessions:        sessions,
		scopes:          scopes,
		auditLogger:     auditLogger,
		issuedTokens:    issuedTokens,
		rememberBrowser: rememberBrowser,
		registry:        signinmethods.Default(),
	}
}

// WithRegistry configures the sign-in method registry; nil uses signinmethods.Default().
func (o *Issuance) WithRegistry(registry *signinmethods.Registry) *Issuance {
	if registry == nil {
		registry = signinmethods.Default()
	}
	o.registry = registry
	o.rememberBrowser = o.rememberBrowser.WithRegistry(registry)
	return o
}

func (o *Issuance) registryOrDefault() *signinmethods.Registry {
	if o != nil && o.registry != nil {
		return o.registry
	}
	return signinmethods.Default()
}

// WithNow configures the clock Issuance uses for its pre-transaction remembered-browser policy
// check; nil uses time.Now().UTC().
func (o *Issuance) WithNow(now func() time.Time) *Issuance {
	o.now = now
	return o
}

func (o *Issuance) currentTime() time.Time {
	if o != nil && o.now != nil {
		return o.now().UTC()
	}
	return time.Now().UTC()
}

// IssuanceResult is what Issuance.Run did. Exactly one of UnregisteredRedirect, InsecureRedirect,
// ClientDisabled, ClientError, NextStep, Code and Tokens is set.
type IssuanceResult struct {
	// UnregisteredRedirect is a redirect URI no longer registered on the client. Nothing may reach it,
	// an error included, so the handler renders the redirect-blocked page naming Client (#241).
	UnregisteredRedirect bool
	// InsecureRedirect is a redirect URI that is plain http off the loopback interface, registered
	// before intake refused the shape. Nothing may reach it either, so the handler renders the same
	// page (#590).
	InsecureRedirect bool
	// ClientDisabled is a client disabled since /auth/authorize. The handler renders the refusal page
	// /auth/authorize renders for one, never a redirect (#197).
	ClientDisabled bool
	// Client is the ceremony's client as loaded, nil when it no longer exists. Read for the
	// UnregisteredRedirect and InsecureRedirect page.
	Client *record.Client

	// ClientError is the error the client is owed by redirect. The ceremony ends with it: it was
	// cleared.
	ClientError *ClientError

	// NextStep is /auth/level1, set when the ceremony was restarted (restart route 2).
	NextStep string
	// SaveErr is the restart's save failure, ceremony.ErrCeremonyReplaced when the browser session no
	// longer holds the ceremony. The handler redirects to NextStep only when it is nil.
	SaveErr error

	// Code is the authorization code issued and committed, for the handler to deliver.
	Code *record.Code
	// Tokens is the implicit grant's tokens, signed and committed, for the handler to deliver.
	Tokens *issuance.ImplicitGrantResponse

	// ClearErr is the clear's failure, for every result but a restart. On UnregisteredRedirect,
	// InsecureRedirect and ClientDisabled the page is rendered anyway unless it is ceremony.ErrCeremonyReplaced: the page
	// reaches no client, and a replay comes back to the same refusal. On ClientError any other failure
	// answers the client server_error instead (#141). On Code and Tokens any failure withholds them:
	// a replay is a retry, and what was issued reaches nobody.
	ClearErr error
}

// Run, in order:
//
//  1. Decides the ceremony (decideIssuance), loading each fact it asks for once and only when asked:
//     the client with its redirect URIs, its flows, the user, the browser's session and its validity,
//     and the scope narrowed to what the user holds. A failed read, and a user who no longer exists,
//     is returned as an error.
//  2. A refusal is logged, and audited where its kind has an audit event, then the ceremony is
//     cleared, or restarted at level 1 for an unusable session that is not prompt=none
//     (refuseUnusableSession).
//  3. Otherwise the narrowed scope replaces the one the issuer reads, and the code (issueCode) or the
//     implicit tokens (issueImplicit) are issued, audited after the commit, and the ceremony cleared.
//
// settings are the request's; sessionIdentifier is the browser's session identifier, empty when the
// request resolved none.
//
// The handler writes every answer after Run returns, so each clear lands before the response that
// depends on it (#141), and everything issued is committed before the clear and the answer.
func (o *Issuance) Run(ctx context.Context, browser issuanceBrowser, settings *record.Settings,
	authContext *ceremony.AuthContext, sessionIdentifier string) (IssuanceResult, error) {

	registry := o.registryOrDefault()
	resolvedPolicy := registry.ResolvePolicy(ctx, settings)

	req := authContext.Request()
	facts := issuanceFacts{
		redirectURI:              req.RedirectURI,
		responseType:             req.ResponseType,
		hintSubject:              req.IDTokenHintSub,
		authStateGeneration:      authContext.AuthStateGeneration,
		sessionIdentifierPresent: sessionIdentifier != "",
		acrLevel:                 authContext.ACRLevel,
		authMethods:              authContext.AuthMethods,
		registry:                 registry,
		policySet:                true,
		level1AuthCompleted:      authContext.Level1AuthCompleted,
		freshLevel1Method:        authContext.FreshLevel1Method,
		freshLevel2Method:        authContext.FreshLevel2Method,
	}

	var (
		client          *record.Client
		ambientSession  *record.UserSession
		presentedSecret rememberedbrowser.Secret
		// scopeField is the field the issuer reads: ConsentedScope when the consent screen wrote one,
		// else Scope. The narrowed scope is written back to it alone (#241 decision 2).
		scopeField     *string
		effectiveScope string
	)

	answer, need := decideIssuance(facts)
	for need != issuanceFactNone {
		switch need {
		case issuanceFactRegistration:
			loaded, err := o.database.GetClientByClientIdentifier(ctx, nil, req.ClientID)
			if err != nil {
				return IssuanceResult{}, err
			}
			registered := []string{}
			if loaded != nil {
				err = o.database.ClientLoadRedirectURIs(ctx, nil, loaded)
				if err != nil {
					return IssuanceResult{}, err
				}
				for _, redirectURI := range loaded.RedirectURIs {
					registered = append(registered, redirectURI.URI)
				}
			}
			client = loaded
			resolvedPolicy = resolvedPolicy.ForClient(client)
			facts.policy = resolvedPolicy.Usable
			facts.policyUsable = resolvedPolicy.IsUsable()
			facts.level2Evidence = level2EvidenceOf(registry, facts.policy, authContext)
			facts.registrationLoaded = true
			facts.registeredRedirectURIs = registered
			facts.clientEnabled = client != nil && client.Enabled
			if client != nil {
				if authContext.AdoptedSessionAuthTime != nil {
					facts.adoptedTarget = authContext.GetTargetACRLevel(client.DefaultACRLevel)
				}
				facts.refusedAdministrativeScopes = protocolvalidation.RefusedAdministrativeScopes(client,
					issuerScope(authContext))
			}

		case issuanceFactFlows:
			// Asked only for a registered client, which the registration check has established.
			facts.flows = &clientFlows{
				implicit:     client.IsImplicitGrantEnabled(settings.ImplicitFlowEnabled),
				code:         client.AuthorizationCodeEnabled,
				requiresDPoP: client.DPoPBoundAccessTokens,
			}

		case issuanceFactUser:
			user, err := o.database.GetUserByID(ctx, nil, authContext.UserID)
			if err != nil {
				return IssuanceResult{}, err
			}
			facts.userLoaded = true
			facts.user = user

		case issuanceFactSession:
			session, err := o.database.GetUserSessionBySessionIdentifier(ctx, nil, sessionIdentifier)
			if err != nil {
				return IssuanceResult{}, err
			}
			ambientSession = session
			facts.sessionLoaded = true
			facts.sessionPresent = session != nil
			facts.sessionOwned = authContext.OwnsSession(session)

		case issuanceFactSessionValidity:
			// No max age: max_age bounds the authentication, which /auth/completed checked. Applied here
			// it would be a deadline for reading the consent screen, and max_age=0 would restart every
			// ceremony forever (#241).
			idleTimeout, maxLifetime := settings.UserSessionLifetimes(ambientSession)
			valid := o.sessions.HasValidUserSession(ambientSession, idleTimeout, maxLifetime, nil)
			facts.sessionValid = &valid

		case issuanceFactRememberedBrowser:
			secret, hasCookie := browser.ReadRememberedBrowserCookie()
			presentedSecret = secret
			decision := o.evaluateRememberedBrowserIssuance(o.currentTime(), settings, client, authContext,
				facts.user, ambientSession, hasCookie)
			allowed := decision.Allowed
			facts.rememberedBrowserAllowed = &allowed

		case issuanceFactEffectiveScope:
			scopeField = &authContext.Scope
			if authContext.ConsentedScope != "" {
				scopeField = &authContext.ConsentedScope
			}
			scope, err := o.scopes.FilterOutScopesWhereUserIsNotAuthorized(ctx, *scopeField, facts.user)
			if err != nil {
				return IssuanceResult{}, err
			}
			effectiveScope = scope
			facts.effectiveScope = &effectiveScope
		}
		answer, need = decideIssuance(facts)
	}

	switch answer.outcome {
	case issuanceRefuseUnregisteredRedirect:
		return o.refuseUnregisteredRedirect(ctx, browser, authContext, client), nil

	case issuanceRefuseInsecureRedirect:
		// No audit event, unlike the deregistered URI's: nobody acted on the client, and the record
		// is what tells the operator which client to move to https (#590 decision 7). The URI is not
		// logged, as at the authorization endpoint (#159).
		slog.WarnContext(ctx, "the redirect URI this ceremony would be answered at uses plain http off the loopback interface, so nothing is issued and nothing is emitted",
			"client_identifier", req.ClientID)
		return IssuanceResult{
			InsecureRedirect: true,
			Client:           client,
			ClearErr:         browser.ClearAuthContext(req.CeremonyID),
		}, nil

	case issuanceRefuseClientDisabled:
		slog.WarnContext(ctx, "the client this ceremony is issuing for has been disabled, so nothing is issued and nothing is emitted",
			"client_identifier", req.ClientID)
		return IssuanceResult{
			ClientDisabled: true,
			ClearErr:       browser.ClearAuthContext(req.CeremonyID),
		}, nil

	case issuanceRefuseImplicitDisabled:
		return refuseFlowDisabled(ctx, browser, authContext, client, protocolvalidation.ImplicitNotAuthorizedErrorMsg), nil

	case issuanceRefuseImplicitAccessTokenDPoPRequired:
		return refuseFlowDisabled(ctx, browser, authContext, client, protocolvalidation.ImplicitDPoPRequiredErrorMsg), nil

	case issuanceRefuseCodeDisabled:
		return refuseFlowDisabled(ctx, browser, authContext, client, protocolvalidation.AuthorizationCodeNotSupportedErrorMsg), nil

	case issuanceRefuseAdministrativeScope:
		// Somebody has authenticated by now, so the refusal is recorded against the ceremony's user
		// (#499 decisions 7 and 9).
		protocolvalidation.LogAdministrativeScopeRefused(ctx, o.auditLogger, client, facts.refusedAdministrativeScopes,
			"issue", authContext.UserID)
		return answerClient(browser, authContext, client, "invalid_scope",
			protocolvalidation.AdministrativeScopeRefusal(facts.refusedAdministrativeScopes).Description()), nil

	case issuanceRefuseUnusablePolicy:
		if authContext.HasPromptValue("none") {
			return answerClient(browser, authContext, client, "server_error", "Internal server error"), nil
		}
		return IssuanceResult{}, errs.WithStack(signinmethods.ErrUnusablePolicy)

	case issuanceRefuseUserDisabled:
		// The event and the answer Completion gives the same condition.
		o.auditLogger.Log(ctx, audit.EventUserDisabled, map[string]interface{}{
			"user_id": facts.user.ID,
		})
		return answerClient(browser, authContext, client, "access_denied", userDisabledDescription), nil

	case issuanceRefuseSecondProof:
		if authContext.HasPromptValue("none") {
			return answerClient(browser, authContext, client, oidc.ErrorInteractionRequired, "Higher authentication level required"), nil
		}
		return o.refuseUnusableSession(ctx, browser, sessionFreshProofDisallowed, authContext, client, ambientSession, sessionIdentifier), nil

	case issuanceRefuseRememberedBrowserDenied:
		return o.refuseRememberedBrowserDenied(ctx, browser, authContext, client, sessionIdentifier), nil

	case issuanceRefuseHintMismatch:
		return answerClient(browser, authContext, client, oidc.ErrorLoginRequired,
			hintMismatchDescription), nil

	case issuanceRefuseUnusableSession:
		return o.refuseUnusableSession(ctx, browser, answer.sessionShape, authContext, client, ambientSession,
			sessionIdentifier), nil

	case issuanceUserMissing:
		return IssuanceResult{}, errs.Errorf("user %v not found", authContext.UserID)

	case issuanceRefuseScopeDenied:
		slog.WarnContext(ctx, "the user holds none of the permissions behind the scopes this ceremony would grant, so nothing is issued",
			"user_id", authContext.UserID,
			"client_identifier", req.ClientID)
		o.auditLogger.Log(ctx, audit.EventIssuanceRefusedScopeDenied, map[string]interface{}{
			"user_id":           authContext.UserID,
			"client_id":         client.ID,
			"client_identifier": req.ClientID,
		})
		// Completion's wording and code for the same condition.
		return answerClient(browser, authContext, client, "access_denied",
			"The user is not authorized to access any of the requested scopes"), nil

	case issuanceRefuseImplicitOpenIDNotConsented:
		slog.WarnContext(ctx, "the implicit ceremony asks for an id token without openid in the scope to issue, so nothing is issued",
			"user_id", authContext.UserID,
			"client_identifier", req.ClientID,
			"response_type", req.ResponseType)
		// ConsentSubmission's wording and code for the same refusal (#907, #903 decision 9).
		return answerClient(browser, authContext, client, "access_denied",
			"The user did not provide consent"), nil
	}

	// A narrowed set is issued rather than refused (RFC 6749 section 3.3, "The authorization server MAY
	// fully or partially ignore the scope requested by the client"), and the client is told what it
	// got: the code's token response carries the granted scope, and the implicit answer a scope
	// parameter (#241 decision 2).
	*scopeField = effectiveScope

	if answer.outcome == issuanceIssueImplicit {
		return o.issueImplicit(ctx, browser, settings, facts.policy, authContext, client, facts.user, ambientSession, sessionIdentifier)
	}
	return o.issueCode(ctx, browser, settings, facts.policy, authContext, client, ambientSession, sessionIdentifier, presentedSecret)
}

// issuerScope is the scope the issuers read: ConsentedScope when the consent screen wrote one, else
// Scope.
func issuerScope(authContext *ceremony.AuthContext) string {
	if authContext.ConsentedScope != "" {
		return authContext.ConsentedScope
	}
	return authContext.Scope
}

// answerClient is a refusal answered to the client by redirect: the ceremony is cleared, and the
// handler answers after the clear (#141). client is the one the registration check loaded, which is
// not nil past that check, so its provenance needs no lookup of its own (#108).
func answerClient(browser ceremonyClearer, authContext *ceremony.AuthContext, client *record.Client,
	code string, description string) IssuanceResult {

	return IssuanceResult{
		ClientError: &ClientError{Client: client, Code: code, Description: description},
		ClearErr:    browser.ClearAuthContext(authContext.Request().CeremonyID),
	}
}

// refuseUnregisteredRedirect answers a ceremony whose redirect URI is no longer registered on its
// client: it is logged, audited and cleared, and the handler renders the redirect-blocked page.
// Nothing is emitted to the URI, an error response included (#241 decision 4). The URI is not logged,
// as at the authorization endpoint: the operator reads it off the client's page.
func (o *Issuance) refuseUnregisteredRedirect(ctx context.Context, browser ceremonyClearer,
	authContext *ceremony.AuthContext, client *record.Client) IssuanceResult {

	req := authContext.Request()
	slog.WarnContext(ctx, "the redirect URI this ceremony would be answered at is no longer registered on the client, so nothing is issued and nothing is emitted",
		"client_identifier", req.ClientID)

	details := map[string]interface{}{
		"user_id":           authContext.UserID,
		"client_identifier": req.ClientID,
	}
	// Absent rather than zero for a client that no longer exists: client 0 names no row.
	if client != nil {
		details["client_id"] = client.ID
	}
	o.auditLogger.Log(ctx, audit.EventIssuanceRefusedRedirectURI, details)

	return IssuanceResult{
		UnregisteredRedirect: true,
		Client:               client,
		ClearErr:             browser.ClearAuthContext(req.CeremonyID),
	}
}

// refuseFlowDisabled answers a ceremony whose client was switched off for its flow:
// unauthorized_client by redirect, with the description the authorize and token endpoints give for
// the same condition (#197).
func refuseFlowDisabled(ctx context.Context, browser ceremonyClearer, authContext *ceremony.AuthContext,
	client *record.Client, description string) IssuanceResult {

	req := authContext.Request()
	slog.WarnContext(ctx, "the client is no longer allowed the flow this ceremony is for, so nothing is issued",
		"client_identifier", req.ClientID,
		"response_type", req.ResponseType)
	return answerClient(browser, authContext, client, "unauthorized_client", description)
}

// refuseUnusableSession is the one answer to "this ceremony cannot bind a grant to this session",
// for every shape and wherever it is learned: by decideIssuance, or by an issuer asking again in its
// transaction (#139 decision 3). Nothing is issued on either branch:
//
//   - prompt=none is answered login_required by redirect after the clear, the answer
//     /auth/authorize gives a silent request with no session: a request that forbids UI cannot be
//     sent to a password form (OIDC Core 1.0 section 3.1.2.1, #129 decision 16).
//   - Any other ceremony is restarted at level 1 (restart route 2): AuthContext.Restart discards the
//     attempt, since whoever signs in next may be someone else, and the ceremony is saved towards
//     /auth/level1 (#140, #436).
//
// Only the expired shape is audited: it is the condition an administrator causes by configuring a
// timeout (#241). ambientSession is read only for the foreign and expired shapes, whose records name
// the user the row belongs to.
func (o *Issuance) refuseUnusableSession(ctx context.Context, browser issuanceBrowser, shape sessionRefusalShape,
	authContext *ceremony.AuthContext, client *record.Client, ambientSession *record.UserSession,
	sessionIdentifier string) IssuanceResult {

	if shape == sessionExpired {
		o.auditLogger.Log(ctx, audit.EventIssuanceRefusedSessionInvalid, map[string]interface{}{
			"user_id":            authContext.UserID,
			"client_id":          client.ID,
			"client_identifier":  authContext.Request().ClientID,
			"session_identifier": sessionIdentifier,
		})
	}

	if authContext.HasPromptValue("none") {
		switch shape {
		case sessionForeign:
			slog.WarnContext(ctx, "the session in this browser belongs to a different user, returning login_required instead of binding this silent ceremony to it",
				"session_identifier", sessionIdentifier,
				"session_user_id", ambientSession.UserID,
				"ceremony_user_id", authContext.UserID)
		case sessionExpired:
			slog.WarnContext(ctx, "the session backing this silent ceremony is no longer within its idle timeout or maximum lifetime, returning login_required instead of issuing a code",
				"session_identifier", sessionIdentifier,
				"session_user_id", ambientSession.UserID)
		case sessionGenerationStale:
			slog.WarnContext(ctx, "the user's authentication generation has moved on since this silent ceremony authenticated, returning login_required instead of issuing anything",
				"ceremony_user_id", authContext.UserID)
		case sessionLevel2EvidenceStale:
			slog.WarnContext(ctx, "this silent ceremony names a level 2 proof from a credential the user no longer holds at that generation, returning login_required instead of issuing anything",
				"ceremony_user_id", authContext.UserID)
		case sessionFreshProofDisallowed:
			slog.WarnContext(ctx, "a sign-in proof in this silent ceremony is no longer accepted under the active policy, returning login_required instead of issuing anything",
				"reason", "method_disallowed",
				"ceremony_user_id", authContext.UserID)
		case sessionLevelUnearned:
			slog.WarnContext(ctx, "this silent ceremony's level claims a second factor its methods do not name, returning login_required instead of issuing anything",
				"ceremony_user_id", authContext.UserID,
				"acr_level", authContext.ACRLevel.String(),
				"auth_methods", authContext.AuthMethods)
		case sessionInvalid:
			slog.WarnContext(ctx, "the session backing this silent ceremony is no longer valid under lock, returning login_required instead of issuing a code",
				"ceremony_user_id", authContext.UserID,
				"session_identifier", sessionIdentifier)
		default:
			slog.WarnContext(ctx, "the session backing this silent ceremony is gone, returning login_required instead of issuing a code",
				"session_identifier", sessionIdentifier)
		}
		return answerClient(browser, authContext, client, oidc.ErrorLoginRequired, "User authentication is required")
	}

	switch shape {
	case sessionForeign:
		slog.WarnContext(ctx, "the session in this browser belongs to a different user, restarting level 1 instead of binding this ceremony to it",
			"session_identifier", sessionIdentifier,
			"session_user_id", ambientSession.UserID,
			"ceremony_user_id", authContext.UserID)
	case sessionExpired:
		slog.WarnContext(ctx, "the session backing this ceremony is no longer within its idle timeout or maximum lifetime, restarting level 1 instead of issuing a code",
			"session_identifier", sessionIdentifier,
			"session_user_id", ambientSession.UserID)
	case sessionGenerationStale:
		slog.WarnContext(ctx, "the user's authentication generation has moved on since this ceremony authenticated, restarting level 1 instead of issuing anything",
			"ceremony_user_id", authContext.UserID)
	case sessionLevel2EvidenceStale:
		slog.WarnContext(ctx, "this ceremony names a level 2 proof from a credential the user no longer holds at that generation, restarting level 1 instead of issuing anything",
			"ceremony_user_id", authContext.UserID)
	case sessionFreshProofDisallowed:
		slog.WarnContext(ctx, "a sign-in proof in this ceremony is no longer accepted under the active policy, restarting level 1 instead of issuing anything",
			"reason", "method_disallowed",
			"ceremony_user_id", authContext.UserID)
	case sessionLevelUnearned:
		slog.WarnContext(ctx, "this ceremony's level claims a second factor its methods do not name, restarting level 1 instead of issuing anything",
			"ceremony_user_id", authContext.UserID,
			"acr_level", authContext.ACRLevel.String(),
			"auth_methods", authContext.AuthMethods)
	case sessionInvalid:
		slog.WarnContext(ctx, "the session backing this ceremony is no longer valid under lock, restarting level 1 instead of issuing a code",
			"ceremony_user_id", authContext.UserID,
			"session_identifier", sessionIdentifier)
	default:
		slog.WarnContext(ctx, "the session backing this ceremony is gone, restarting level 1 instead of issuing a code",
			"session_identifier", sessionIdentifier)
	}
	transition := captureRememberedBrowserTransition(authContext)
	authContext.Restart()
	return IssuanceResult{NextStep: "/auth/level1", SaveErr: saveStepTransition(browser, transition, authContext)}
}

// refuseRememberedBrowserDenied answers a marked optional grant whose remembered-browser skip
// permission no longer holds while the user and session remain valid (#1172 decision 8):
//   - prompt=none answers interaction_required ("Higher authentication level required")
//   - interactive ceremonies restart at /auth/level1 with conditional remembered-browser save.
func (o *Issuance) refuseRememberedBrowserDenied(ctx context.Context, browser issuanceBrowser,
	authContext *ceremony.AuthContext, client *record.Client, sessionIdentifier string) IssuanceResult {

	if authContext.HasPromptValue("none") {
		slog.WarnContext(ctx, "remembered-browser skip permission no longer holds for this silent ceremony, returning interaction_required instead of issuing a grant",
			"ceremony_user_id", authContext.UserID,
			"client_identifier", authContext.Request().ClientID,
			"session_identifier", sessionIdentifier)
		return answerClient(browser, authContext, client, oidc.ErrorInteractionRequired,
			"Higher authentication level required")
	}

	slog.WarnContext(ctx, "remembered-browser skip permission no longer holds for this ceremony, restarting level 1 instead of issuing a grant",
		"ceremony_user_id", authContext.UserID,
		"client_identifier", authContext.Request().ClientID,
		"session_identifier", sessionIdentifier)
	transition := captureRememberedBrowserTransition(authContext)
	authContext.Restart()
	return IssuanceResult{NextStep: "/auth/level1", SaveErr: saveStepTransition(browser, transition, authContext)}
}

func (o *Issuance) evaluateRememberedBrowserIssuance(now time.Time, settings *record.Settings,
	client *record.Client, authContext *ceremony.AuthContext, user *record.User,
	session *record.UserSession, hasCookie bool) rememberbrowser.Decision {

	purpose := rememberbrowser.PurposeReuse
	if authContext.Level1AuthCompleted {
		purpose = rememberbrowser.PurposeIssueBoundSkip
	}
	matchesBinding := session != nil &&
		session.RememberedBrowserManagementID.Valid &&
		record.IsCanonicalRememberedBrowserManagementID(session.RememberedBrowserManagementID.String)
	entry := rememberbrowser.EntryEvidence{
		Present:               hasCookie,
		Valid:                 hasCookie,
		UserID:                user.ID,
		MatchesSessionBinding: hasCookie && matchesBinding,
	}
	return o.rememberBrowser.Evaluate(rememberbrowser.EvaluationInput{
		Purpose:          purpose,
		Now:              now,
		Settings:         settings,
		Client:           client,
		AuthContext:      authContext,
		User:             user,
		Session:          session,
		OTPSetupRequired: authContext.OTPKeyURL != "",
		Entry:            entry,
	})
}

func (o *Issuance) newRememberedBrowserIssuanceCheck(settings *record.Settings, client *record.Client,
	authContext *ceremony.AuthContext, presentedSecret rememberedbrowser.Secret) *issuance.RememberedBrowserIssuanceCheck {

	purpose := rememberbrowser.PurposeReuse
	if authContext.Level1AuthCompleted {
		purpose = rememberbrowser.PurposeIssueBoundSkip
	}
	acSnapshot := *authContext
	return &issuance.RememberedBrowserIssuanceCheck{
		SettingsID:        settings.ID,
		ClientRowID:       client.ID,
		OTPSetupRequired:  acSnapshot.OTPKeyURL != "",
		PresentedSecret:   presentedSecret,
		FreshLevel1Method: freshLevel1MethodOf(o.registryOrDefault(), authContext),
		EvaluatePolicy: func(now time.Time, lockedSettings *record.Settings, lockedClient *record.Client,
			lockedUser *record.User, lockedSession *record.UserSession, entryConfirmed bool) bool {
			entry := rememberbrowser.EntryEvidence{
				Present: !presentedSecret.IsZero(),
			}
			if entryConfirmed && lockedUser != nil {
				entry.Valid = true
				entry.UserID = lockedUser.ID
				entry.MatchesSessionBinding = true
			}
			return o.rememberBrowser.Evaluate(rememberbrowser.EvaluationInput{
				Purpose:          purpose,
				Now:              now,
				Settings:         lockedSettings,
				Client:           lockedClient,
				AuthContext:      &acSnapshot,
				User:             lockedUser,
				Session:          lockedSession,
				OTPSetupRequired: acSnapshot.OTPKeyURL != "",
				Entry:            entry,
			}).Allowed
		},
	}
}

// issueCode is the authorization code arm. In order:
//
//  1. Issues the code, bound to the browser's session (IssueAuthCodeTx). The issuer's transaction
//     takes the session row before the insert, which orders the code against a termination of that
//     session (#139), asks the claim to a one-time code again under the user's row (#542), and for
//     marked optional codes rechecks policy, generations, session, cookie, and entry under
//     decision 5's lock order (#1172 decision 8). Refusals are answered after the issuer has rolled
//     back.
//  2. Audits the code, after the commit; any other issuer failure is returned before it.
//  3. Clears the ceremony. A failed clear withholds the code: it is stored only as a digest, so it
//     reaches nobody, and a reload issues another (#248 part 6, #436).
func (o *Issuance) issueCode(ctx context.Context, browser issuanceBrowser, settings *record.Settings,
	activePolicy signinmethods.LevelPolicy, authContext *ceremony.AuthContext, client *record.Client,
	ambientSession *record.UserSession, sessionIdentifier string,
	presentedSecret rememberedbrowser.Secret) (IssuanceResult, error) {

	input := newCreateCodeInputWithPolicy(o.registryOrDefault(), activePolicy, authContext, sessionIdentifier)
	if isMarkedOptionalGrant(authContext.ACRLevel, authContext.AuthMethods) {
		input.RememberedBrowser = o.newRememberedBrowserIssuanceCheck(settings, client, authContext, presentedSecret)
	}
	code, err := o.codes.IssueAuthCodeTx(ctx, input)
	if errors.Is(err, signinmethods.ErrUnusablePolicy) {
		if authContext.HasPromptValue("none") {
			return answerClient(browser, authContext, client, "server_error", "Internal server error"), nil
		}
		return IssuanceResult{}, err
	}
	if errors.Is(err, signinmethods.ErrFreshProofDisallowed) {
		return o.refuseUnusableSession(ctx, browser, sessionFreshProofDisallowed, authContext, client, ambientSession,
			sessionIdentifier), nil
	}
	if errors.Is(err, signinmethods.ErrLevel2EvidenceStale) {
		return o.refuseUnusableSession(ctx, browser, sessionLevel2EvidenceStale, authContext, client, ambientSession,
			sessionIdentifier), nil
	}
	if errors.Is(err, issuance.ErrIssuingUserDisabled) {
		o.auditLogger.Log(ctx, audit.EventUserDisabled, map[string]interface{}{
			"user_id": authContext.UserID,
		})
		return answerClient(browser, authContext, client, "access_denied", userDisabledDescription), nil
	}
	if errors.Is(err, issuance.ErrIssuingRememberedBrowserDenied) {
		return o.refuseRememberedBrowserDenied(ctx, browser, authContext, client, sessionIdentifier), nil
	}
	if errors.Is(err, issuance.ErrIssuingSessionInvalid) {
		return o.refuseUnusableSession(ctx, browser, sessionInvalid, authContext, client, ambientSession,
			sessionIdentifier), nil
	}
	req := authContext.Request()
	if errors.Is(err, issuance.ErrIssuingClientGone) {
		slog.WarnContext(ctx, "the client this ceremony is issuing for no longer exists under the identifier it named, refusing to issue a code",
			"client_identifier", req.ClientID,
			"session_identifier", sessionIdentifier)
	}
	if errors.Is(err, issuance.ErrIssuingSessionGone) || errors.Is(err, issuance.ErrIssuingClientGone) {
		return o.refuseUnusableSession(ctx, browser, sessionGone, authContext, client, ambientSession,
			sessionIdentifier), nil
	}
	if err != nil {
		return IssuanceResult{}, err
	}

	o.auditLogger.Log(ctx, audit.EventCreatedAuthCode, map[string]interface{}{
		"user_id":   input.UserID,
		"client_id": code.ClientID,
		"code_id":   code.ID,
	})

	return IssuanceResult{Code: code, ClearErr: browser.ClearAuthContext(req.CeremonyID)}, nil
}

// newCreateCodeInput copies the fields an authorization code is written from off the ceremony, with
// the session the code binds to. Issuance names only these, so it depends on no ceremony state it
// does not read (#437).
func newCreateCodeInput(authContext *ceremony.AuthContext, sessionIdentifier string) *issuance.CreateCodeInput {
	registry := signinmethods.Default()
	return newCreateCodeInputWithPolicy(registry, registry.DefaultPolicy(), authContext, sessionIdentifier)
}

func newCreateCodeInputWithPolicy(registry *signinmethods.Registry, policy signinmethods.LevelPolicy,
	authContext *ceremony.AuthContext, sessionIdentifier string) *issuance.CreateCodeInput {
	req := authContext.Request()
	return &issuance.CreateCodeInput{
		ClientID:            req.ClientID,
		RedirectURI:         req.RedirectURI,
		ResponseMode:        req.ResponseMode,
		Scope:               authContext.Scope,
		ConsentedScope:      authContext.ConsentedScope,
		CodeChallenge:       req.CodeChallenge,
		CodeChallengeMethod: req.CodeChallengeMethod,
		State:               req.State,
		Nonce:               req.Nonce,
		UserAgent:           req.UserAgent,
		IPAddress:           req.IPAddress,
		UserID:              authContext.UserID,
		ACRLevel:            authContext.ACRLevel,
		AuthMethods:         authContext.AuthMethods,
		AuthenticatedAt:     authContext.AuthenticatedAt,
		AuthStateGeneration: authContext.AuthStateGeneration,
		SessionIdentifier:   sessionIdentifier,
		Level2Evidence:      level2EvidenceOf(registry, policy, authContext),
		DPoPJkt:             req.DPoPJkt,
	}
}

// issueImplicit is the implicit arm, for a response type naming token, id_token or both (RFC 6749
// section 4.2, OIDC Core 1.0 section 3.2). In order:
//
//  1. Refuses a ceremony with no auth time. /auth/completed always sets one from the session it
//     binds to, and an auth_time is never invented for the tokens (#580 decision 5).
//  2. Signs the tokens, bound to the browser's session (IssueImplicitTx), in a transaction that takes
//     the session row first and asks the claim to a one-time code again, as for a code (#197, #542).
//     A session gone or an authenticator removed by then is refuseUnusableSession's, answered after
//     the issuer has rolled back; any other failure is returned.
//  3. Audits the tokens and counts them, after the commit.
//  4. Clears the ceremony. A failed clear withholds the tokens.
//
// client and user are the ones the registration and the user checks loaded, neither nil past them.
func (o *Issuance) issueImplicit(ctx context.Context, browser issuanceBrowser, settings *record.Settings,
	activePolicy signinmethods.LevelPolicy, authContext *ceremony.AuthContext, client *record.Client,
	user *record.User, ambientSession *record.UserSession,
	sessionIdentifier string) (IssuanceResult, error) {

	if authContext.AuthenticatedAt == nil || authContext.AuthenticatedAt.IsZero() {
		return IssuanceResult{}, errs.Errorf("the ceremony for user %v has no auth time to issue the implicit grant with",
			authContext.UserID)
	}

	req := authContext.Request()
	rtInfo := protocolvalidation.ParseResponseType(req.ResponseType)
	issueAccessToken := rtInfo.HasToken
	issueIDToken := rtInfo.HasIDToken
	scope := issuerScope(authContext)

	tokens, err := o.tokens.IssueImplicitTx(ctx, settings, &issuance.ImplicitGrantInput{
		Client:              client,
		User:                user,
		Scope:               scope,
		ACRLevel:            authContext.ACRLevel,
		AuthMethods:         authContext.AuthMethods,
		SessionIdentifier:   sessionIdentifier,
		Nonce:               req.Nonce,
		AuthenticatedAt:     *authContext.AuthenticatedAt,
		AuthStateGeneration: authContext.AuthStateGeneration,
		Level2Evidence:      level2EvidenceOf(o.registryOrDefault(), activePolicy, authContext),
	}, issueAccessToken, issueIDToken)
	if errors.Is(err, signinmethods.ErrUnusablePolicy) {
		if authContext.HasPromptValue("none") {
			return answerClient(browser, authContext, client, "server_error", "Internal server error"), nil
		}
		return IssuanceResult{}, err
	}
	if errors.Is(err, signinmethods.ErrFreshProofDisallowed) {
		return o.refuseUnusableSession(ctx, browser, sessionFreshProofDisallowed, authContext, client, ambientSession,
			sessionIdentifier), nil
	}
	if errors.Is(err, signinmethods.ErrLevel2EvidenceStale) {
		return o.refuseUnusableSession(ctx, browser, sessionLevel2EvidenceStale, authContext, client, ambientSession,
			sessionIdentifier), nil
	}
	if errors.Is(err, issuance.ErrIssuingSessionGone) {
		return o.refuseUnusableSession(ctx, browser, sessionGone, authContext, client, ambientSession,
			sessionIdentifier), nil
	}
	if err != nil {
		return IssuanceResult{}, err
	}

	o.auditLogger.Log(ctx, audit.EventTokenIssuedImplicitResponse, map[string]interface{}{
		"user_id":            user.ID,
		"client_id":          client.ID,
		"scope":              scope,
		"response_type":      req.ResponseType,
		"issue_access_token": issueAccessToken,
		"issue_id_token":     issueIDToken,
	})
	o.issuedTokens.Issued(oidc.GrantTypeImplicit)

	return IssuanceResult{Tokens: tokens, ClearErr: browser.ClearAuthContext(req.CeremonyID)}, nil
}
