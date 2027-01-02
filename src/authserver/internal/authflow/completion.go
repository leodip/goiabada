package authflow

import (
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"strings"
	"time"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/backchannel"
	"github.com/leodip/goiabada/authserver/internal/ceremony"
	"github.com/leodip/goiabada/authserver/internal/oidc"
	"github.com/leodip/goiabada/authserver/internal/permissions"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/rememberbrowser"
	"github.com/leodip/goiabada/authserver/internal/rememberedbrowser"
	"github.com/leodip/goiabada/authserver/internal/revocation"
	"github.com/leodip/goiabada/authserver/internal/signinmethods"
	"github.com/leodip/goiabada/authserver/internal/usersession"
	"github.com/leodip/goiabada/core/errs"
)

// rememberedBrowserCleanupTimeout bounds best-effort CleanupUnissuedEntry once detached from a
// failing request's cancellation, matching usersession.AbandonUserSession (#386, #1169 decision 6).
const rememberedBrowserCleanupTimeout = 10 * time.Second

// userDisabledDescription is the error_description of the access_denied a ceremony is answered with
// when its user turns out to be disabled: the session shortcut at /auth/authorize,
// checkStepProof / checkBoundStepProof (on every step between level 1 and /auth/issue, #945
// decision 2), /auth/completed once the credential is accepted (Completion),
// and /auth/issue before anything is minted (#197). decideSilentAuthentication answers the same
// condition with its own description, which the silent checks table on the docs' prompt page holds.
const userDisabledDescription = "The user account is disabled."

// hintMismatchDescription is the error_description of the login_required a ceremony is answered
// with when its user is not the id_token_hint's. /auth/completed answers with it before anything
// is bound, so the mismatched sign-in leaves no session behind (#535), and /auth/issue answers
// with it as the last line. decideSilentAuthentication answers the same condition with its own
// description, which the silent checks table on the docs' prompt page holds.
const hintMismatchDescription = "The authenticated user does not match the id_token_hint"

// completionDatabase is what Completion reads and writes: the browser's session with its user, the
// client, the ceremony's user, and the stored consent. It embeds revocation.Database because a
// foreign session is ended through revocation.TerminateUserSessionTx. data.Database satisfies it.
type completionDatabase interface {
	revocation.Database

	GetClientByClientIdentifier(ctx context.Context, tx *sql.Tx, clientIdentifier string) (*record.Client, error)
	GetConsentByUserIDAndClientID(ctx context.Context, tx *sql.Tx, userID int64, clientID int64) (*record.UserConsent, error)
	GetRememberedBrowserBySecretHash(ctx context.Context, tx *sql.Tx, secretHash record.RememberedBrowserSecretHash) (*record.RememberedBrowser, error)
	GetUserByID(ctx context.Context, tx *sql.Tx, userID int64) (*record.User, error)
	GetUserPermissionScopes(ctx context.Context, tx *sql.Tx, userID int64) ([]string, error)
	RecordRememberedBrowserLastUsedAt(ctx context.Context, tx *sql.Tx, userID int64, managementID string, usedAt time.Time) (bool, error)
	UserSessionLoadUser(ctx context.Context, tx *sql.Tx, userSession *record.UserSession) error
}

// completionSessions is what Completion asks of the user sessions: whether the browser's is valid,
// whether a bind would be refused as stale, the reuse arm's bind, and the create arm's start and the
// deletion of a started session it could not bind to the browser session. *usersession.Manager
// satisfies it.
type completionSessions interface {
	sessionValidity
	AuthenticationIsStale(ctx context.Context, sessionIdentifier string,
		authentication usersession.Authentication) (bool, error)
	BindUserSession(ctx context.Context, sessionIdentifier string, clientID int64,
		authentication usersession.Authentication, replace bool, level2Generation *int64, ipAddress string) (*record.UserSession, error)
	BindUserSessionWithOptIn(ctx context.Context, sessionIdentifier string, clientID int64,
		authentication usersession.Authentication, replace bool, level2Generation *int64, ipAddress string,
		optIn *usersession.RememberedBrowserOptIn) (*record.UserSession, rememberedbrowser.OptInResult, error)
	BindUserSessionWithSkip(ctx context.Context, sessionIdentifier string, clientID int64,
		authentication usersession.Authentication, replace bool, level2Generation *int64, ipAddress string,
		skip *usersession.RememberedBrowserSkip) (*record.UserSession, rememberedbrowser.NewSkipResult, error)
	BindUserSessionWithReuse(ctx context.Context, sessionIdentifier string, clientID int64,
		authentication usersession.Authentication, ipAddress string,
		reuse *usersession.RememberedBrowserReuse) (*record.UserSession, error)
	StartNewUserSession(ctx context.Context, clientID int64, authentication usersession.Authentication,
		authStateGeneration int64, level2Generation *int64, device usersession.Device, ipAddress string,
		replacing *record.UserSession, settings *record.Settings) (*record.UserSession, []usersession.Removal, error)
	StartNewUserSessionWithOptIn(ctx context.Context, clientID int64, authentication usersession.Authentication,
		authStateGeneration int64, level2Generation *int64, device usersession.Device, ipAddress string,
		replacing *record.UserSession, settings *record.Settings,
		optIn *usersession.RememberedBrowserOptIn) (*record.UserSession, []usersession.Removal, rememberedbrowser.OptInResult, error)
	StartNewUserSessionWithSkip(ctx context.Context, clientID int64, authentication usersession.Authentication,
		authStateGeneration int64, level2Generation *int64, device usersession.Device, ipAddress string,
		replacing *record.UserSession, settings *record.Settings,
		skip *usersession.RememberedBrowserSkip) (*record.UserSession, []usersession.Removal, rememberedbrowser.NewSkipResult, error)
	AbandonUserSession(ctx context.Context, userSession *record.UserSession, cause error) error
}

// scopeFilter narrows a scope to what the user holds. *permissions.Checker satisfies it.
type scopeFilter interface {
	FilterOutScopesWhereUserIsNotAuthorized(ctx context.Context, scope string, user *record.User) (string, error)
}

// auditLogger records one security event under the request's context. *audit.Logger
// satisfies it.
type auditLogger interface {
	Log(ctx context.Context, auditEvent string, details map[string]interface{})
}

// logoutTokenSender tells the apps a foreign session served, with the logout tokens its termination
// collected, once the termination has committed (#784). *backchannel.Sender satisfies it; issuer is
// the tokens' iss.
type logoutTokenSender interface {
	Send(ctx context.Context, issuer string, deliveries []backchannel.Delivery)
}

// completionBrowser is what Completion does through the handler's per-request adapter, which
// satisfies it. Its save, clear and rotations land only while the browser session still holds this
// ceremony, and otherwise answer ceremony.ErrCeremonyReplaced and write nothing (#579); the device
// cookie is written once the create arm has bound its session.
type completionBrowser interface {
	stepTransitionBrowser
	rememberedBrowserWorkConsumer
	ceremonyClearer
	// sessionRotator is the reuse arm's rotation.
	sessionRotator
	// ConfirmCeremony writes nothing: it answers nil while the browser session, read afresh, still
	// holds the ceremony, the create arm's check before it ends or creates anything.
	ConfirmCeremony(ceremonyID string) error
	// RegenerateSessionAndBind rotates the browser session's identifier and writes the user session
	// named into it, the create arm's rotation, keeping no ceremony held for a user other than userID.
	// It records keepSignedIn in the same write, as RecordKeepSignedIn does.
	RegenerateSessionAndBind(ceremonyID string, userID int64, userSessionIdentifier string,
		keepSignedIn ceremony.KeepSignedIn) error
	// RecordKeepSignedIn records in the browser session the password entry's Stay signed in
	// answer and never-outlives mark, which the session's cookie follows from then on (#743
	// decisions 2 and 5, #778, #1107 decision 7).
	RecordKeepSignedIn(ceremonyID string, keepSignedIn ceremony.KeepSignedIn) error
	// Device is the browser the request comes from: its device cookie's identifier, or a new one,
	// and its display labels.
	Device() usersession.Device
	// WriteDeviceCookie gives the browser its device identifier, kept for maxLifetimeInSeconds, the
	// maximum lifetime the new session started under, up to 400 days. It cannot fail.
	WriteDeviceCookie(identifier string, maxLifetimeInSeconds int)
	// ReadRememberedBrowserCookie reads any syntactically valid __Host-authserver_remembered secret
	// from the request without writing or clearing cookies (#1169 decision 2).
	ReadRememberedBrowserCookie() (rememberedbrowser.Secret, bool)
	// PublishRememberedBrowserOptIn publishes a committed opt-in cookie once after the final
	// browser save leaving completion, or discards the candidate and cleans up the unissued row on
	// a known post-commit failure (#1169 decision 6, #1172 decision 4).
	PublishRememberedBrowserOptIn(ctx context.Context, userID int64, result rememberedbrowser.OptInResult,
		signInOK bool, browserSaveErr error) (bool, error)
}

// Completion is GET /auth/completed, reached once a ceremony's authentication is complete
// (authentication_completed). It binds the ceremony to a user session and sends it on to consent
// or to issuance. The route table builds one.
type Completion struct {
	database        completionDatabase
	sessions        completionSessions
	auditLogger     auditLogger
	scopes          scopeFilter
	legalDocuments  legalDocumentsOwed
	logoutTokens    logoutTokenSender
	rememberBrowser rememberbrowser.SignInPolicy
	registry        *signinmethods.Registry
	now             func() time.Time
}

// NewCompletion builds the operation over the database, the user sessions, the audit log, the
// scope filter, the legal documents, the logout token sender, and the trusted remembered-browser
// sign-in policy it uses.
func NewCompletion(database completionDatabase, sessions completionSessions, auditLogger auditLogger,
	scopes scopeFilter, legalDocuments legalDocumentsOwed, logoutTokens logoutTokenSender,
	rememberBrowser rememberbrowser.SignInPolicy) *Completion {

	return &Completion{
		database:        database,
		sessions:        sessions,
		auditLogger:     auditLogger,
		scopes:          scopes,
		legalDocuments:  legalDocuments,
		logoutTokens:    logoutTokens,
		rememberBrowser: rememberBrowser,
		registry:        signinmethods.Default(),
	}
}

// WithRegistry configures the sign-in method registry; nil uses signinmethods.Default().
func (o *Completion) WithRegistry(registry *signinmethods.Registry) *Completion {
	if registry == nil {
		registry = signinmethods.Default()
	}
	o.registry = registry
	o.rememberBrowser = o.rememberBrowser.WithRegistry(registry)
	return o
}

func (o *Completion) registryOrDefault() *signinmethods.Registry {
	if o != nil && o.registry != nil {
		return o.registry
	}
	return signinmethods.Default()
}

// WithNow configures the clock the 30-minute password cap reads; nil uses time.Now().UTC().
func (o *Completion) WithNow(now func() time.Time) *Completion {
	o.now = now
	return o
}

// AccountDeletionProof carries the verified fresh-authentication facts Completion produces for a
// Delete Account flow (AccountFlowID != ""), so the HTTP handler can record the flow-scoped
// single-use 5-minute confirmation proof in the browser session (#1275).
type AccountDeletionProof struct {
	FlowID              string
	UserID              int64
	SessionIdentifier   string
	AuthStateGeneration int64
	VerifiedAt          time.Time
}

// CompletionResult is what Completion.Run did. Exactly one of NextStep, AccountReturnPath,
// ClientError, Stale and Replaced is set.
type CompletionResult struct {
	// NextStep is the route the ceremony was saved to go to: /auth/level1 on a restart,
	// /auth/keep-signed-in when pausing before binding for the post-authentication cookie choice,
	// and once bound /auth/legal-acceptance when the user owes a legal document, or /auth/consent
	// or /auth/issue.
	NextStep string
	// AccountReturnPath is the validated local /account... path on authserver that an internal
	// account step-up ceremony redirects to after binding its session and clearing the ceremony
	// (#1275). Empty for normal OAuth ceremonies.
	AccountReturnPath string
	// AccountDeletionProof is populated alongside AccountReturnPath when an internal Delete Account
	// ceremony (AccountFlowID != "") completed fresh authentication (#1275).
	AccountDeletionProof *AccountDeletionProof
	// SaveErr is the save's failure, ceremony.ErrCeremonyReplaced when the browser session no longer
	// holds the ceremony. The handler redirects to NextStep only when it is nil.
	SaveErr error

	// ClientError is the error the client is owed: login_required for a user who is not the
	// id_token_hint's, access_denied for a disabled user or when the filtered effective scope is
	// empty or holds only offline_access. The ceremony ends with it: it was cleared.
	ClientError *ClientError
	// ClearErr is the clear's failure: ceremony.ErrCeremonyReplaced, which answers the "no longer
	// active" page and nothing to the client, or any other, which answers the client server_error in
	// place of ClientError (#141).
	ClearErr error

	// Stale is a bind refused because a newer authentication had already reached the session
	// (usersession.ErrStaleAuthentication, #538). Nothing was bound, rotated or saved, and the handler
	// answers the "no longer active" page.
	Stale bool
	// Replaced is a rotation or a confirmation finding the browser session no longer holding this
	// ceremony, or gone. Nothing was bound to the browser session, and the handler answers it as any
	// step of a replaced ceremony (#579).
	Replaced bool
}

// Run, in order:
//
//  1. Loads the browser's user session by sessionIdentifier with its user, then the client; a failed
//     read or a client not found is returned as an error.
//  2. Decides the mode (decideCompletion): reuseSession, createSession or restartAtLevel1.
//  3. Unless it restarts, loads the ceremony's user and decides on it before anything is bound
//     (decideBeforeBinding): a missing user is an error, a user who is not the id_token_hint's is
//     answered login_required, a disabled one is audited and answered access_denied, each refusal
//     after the ceremony is cleared, and a moved generation, a disallowed fresh proof
//     (beforeBindingFreshProofDisallowed), a removed authenticator or a password past the
//     30-minute cap (#945 decision 6, #1110) restarts. A
//     user who is not the hint's, on a create arm arriving with another user's session, first ends
//     that session as the create arm would (ConfirmCeremony, terminateForeignSession), and starts
//     none (#133).
//  4. Unless it restarts, when settings.KeepSignedIn is ask, Level1AuthCompleted is true, and
//     KeepSignedIn is still nil, checks whether the user holds an administrative permission: a
//     non-administrator pauses at requires_keep_signed_in and saves only the ceremony towards
//     /auth/keep-signed-in (no bind, rotation, or device cookie, #1167); an administrator
//     pre-resolves the level-1 authentication's NeverOutlives policy (keepSignedInForLevel1Auth).
//  5. A restart (restart route 1) discards the attempt (AuthContext.Restart) and saves the ceremony
//     towards /auth/level1.
//  6. Binds: the reuse arm (bindReusedSession) or the create arm (bindNewSession). A fresh level-1
//     ceremony resolves the effective keep-signed-in policy (resolveKeepSignedIn /
//     keepSignedInForLevel1Auth, reusing any pre-resolved administrator result) before checking
//     whether a reused session stays valid under the resulting lifetimes and replacing it when it
//     does not. The write asking decideBeforeBinding's question again and finding the authenticator
//     gone restarts; a stale bind is Stale; a browser session no longer holding this ceremony is
//     Replaced.
//  7. Takes the ceremony's auth time from the bound session, and refuses one with none: such a
//     session cannot be stored (StartNewUserSession refuses a zero instant, migration 000062 ended
//     every older session), and an auth_time is never invented for it (#580 decision 5).
//  8. Sets the ceremony's ACR against the bound session (AuthContext.SetACRLevel).
//  9. Decides where the bound ceremony goes (routeBoundCeremony), loading what it asks for: the scope
//     narrowed to what the user holds, which replaces the ceremony's, and the stored consent. An
//     effective scope left empty or with only offline_access is answered access_denied after the
//     clear. A user who owes the
//     acceptance step a legal document for the client is saved towards /auth/legal-acceptance, which
//     decides consent or issuance once the documents are accepted (#622); otherwise the ceremony is
//     saved towards /auth/consent or /auth/issue.
//
// settings are the request's, for the session's bounds; ipAddress is the browser's, recorded on the
// session it binds to.
//
// The user is decided on before either arm binds, so a refusal or a restart leaves no session row, no
// rotated identifier and no record of a session behind it (#522 decision 6). The restart arm needs no
// user: it binds nothing and the password step reads the user afresh.
func (o *Completion) Run(ctx context.Context, browser completionBrowser, settings *record.Settings,
	authContext *ceremony.AuthContext, sessionIdentifier string, ipAddress string) (CompletionResult, error) {

	// A ceremony whose pending remembered-browser work was already consumed in authentication_completed
	// belongs exclusively to the winning completion request (#1172 decision 4). Any racing or retried
	// request reading RememberBrowserSpent == true must not bind, pause, or restart.
	if authContext.RememberBrowserSpent {
		return CompletionResult{Replaced: true}, nil
	}

	registry := o.registryOrDefault()
	resolvedPolicy, policyErr := registry.ResolveUsablePolicy(ctx, settings)
	if policyErr != nil {
		return CompletionResult{}, policyErr
	}

	userSession, err := o.database.GetUserSessionBySessionIdentifier(ctx, nil, sessionIdentifier)
	if err != nil {
		return CompletionResult{}, err
	}
	err = o.database.UserSessionLoadUser(ctx, nil, userSession)
	if err != nil {
		return CompletionResult{}, err
	}

	req := authContext.Request()
	var client *record.Client
	if !req.IsInternalAccount() || req.ClientID != "" {
		client, err = o.database.GetClientByClientIdentifier(ctx, nil, req.ClientID)
		if err != nil {
			return CompletionResult{}, err
		}
		if client == nil {
			return CompletionResult{}, errs.Errorf("client %v not found", req.ClientID)
		}
	}

	resolvedPolicy = resolvedPolicy.ForClient(client)
	if !resolvedPolicy.IsUsable() {
		return CompletionResult{}, errs.WithStack(signinmethods.ErrUnusablePolicy)
	}
	activePolicy := resolvedPolicy.Usable
	targetACRLevel := stepTargetACRLevel(authContext, client)
	idleTimeout, maxLifetime := settings.UserSessionLifetimes(userSession)
	validitySession := userSession
	maxAge := authContext.RequestedMaxAge()
	if authContext.AdoptedSessionAuthTime != nil && userSession != nil {
		if maxAge != nil {
			validitySession = sessionForCompletion(registry, activePolicy, userSession, authContext)
		}
		authContext.AuthMethods = ceremony.AcceptedSessionMethods(registry, activePolicy, authContext.AuthMethods, &userSession.User)
	}
	credentialEntered := authContext.AuthenticatedAt != nil && !authContext.AuthenticatedAt.IsZero()
	plan := decideCompletion(completionFacts{
		sessionPresent:  userSession != nil,
		sessionValid:    o.sessions.HasValidUserSession(validitySession, idleTimeout, maxLifetime, maxAge),
		sessionOwned:    authContext.OwnsSession(userSession),
		level1Completed: authContext.Level1AuthCompleted,
		// AuthenticatedAt is set by the password and the OTP steps when a credential is entered, and is
		// nil on an SSO pass. It is no proof of level 1, since OTP alone sets it (#129 decision 15).
		credentialEntered:        credentialEntered,
		raisesPrivilege:          usersession.WillRaisePrivilegeWithRegistry(registry, userSession, authContext.AuthMethods, targetACRLevel),
		level2GenerationCaptured: authContext.Level2Generation != nil,
		target:                   targetACRLevel,
	})
	if req.IsInternalAccount() {
		// An internal account ceremony that demanded fresh authentication or a Delete Account flow
		// proof must never complete without a credential entered in this ceremony (and Delete
		// Account always requires fresh level-1 proof) (#1275).
		if (req.RequireFreshAuth && !credentialEntered) ||
			(req.AccountFlowID != "" && (!authContext.Level1AuthCompleted || !credentialEntered)) {
			plan = restartAtLevel1()
		}
	}

	level2Evidence := level2EvidenceOf(registry, activePolicy, authContext)
	var user *record.User
	if _, restarts := plan.(restartPlan); !restarts {
		user, err = o.database.GetUserByID(ctx, nil, authContext.UserID)
		if err != nil {
			return CompletionResult{}, err
		}

		proofDisallowed := user != nil && !checkFreshProofAllowed(registry, activePolicy, authContext, user)
		if user != nil && authContext.AdoptedSessionAuthTime != nil && ceremony.MissingSecondProof(registry, activePolicy, targetACRLevel, authContext.AuthMethods, user) {
			proofDisallowed = true
		}
		switch decideBeforeBindingWithRegistry(registry, user, authContext.AuthStateGeneration, level2Evidence,
			req.IDTokenHintSub, authContext.Level1ProofExpired(nowUTC(o.now)), proofDisallowed) {
		case beforeBindingUserMissing:
			return CompletionResult{}, errs.New("user not found")
		case beforeBindingHintMismatch:
			// The sign-in is refused, but the browser has still changed hands: the session it
			// arrived with, when it is another user's, is ended as the create arm would end it,
			// and no session is started for this user (#133, #535).
			if create, creates := plan.(createSessionPlan); creates && create.terminatesForeignSession() {
				err = browser.ConfirmCeremony(req.CeremonyID)
				if err == nil {
					err = o.terminateForeignSession(ctx, settings, authContext, client, userSession)
				}
				switch {
				case errors.Is(err, ceremony.ErrCeremonyReplaced):
					return CompletionResult{Replaced: true}, nil
				case err != nil:
					return CompletionResult{}, err
				}
			}
			return CompletionResult{
				ClientError: &ClientError{Client: client, Code: oidc.ErrorLoginRequired,
					Description: hintMismatchDescription},
				ClearErr: browser.ClearAuthContext(req.CeremonyID),
			}, nil
		case beforeBindingUserDisabled:
			o.auditLogger.Log(ctx, audit.EventUserDisabled, map[string]interface{}{
				"user_id": user.ID,
			})
			return CompletionResult{
				ClientError: &ClientError{Client: client, Code: "access_denied", Description: userDisabledDescription},
				ClearErr:    browser.ClearAuthContext(req.CeremonyID),
			}, nil
		case beforeBindingGenerationMoved:
			slog.WarnContext(ctx, "the user's authentication generation has moved on since this ceremony authenticated, restarting level 1 instead of binding a session",
				"ceremony_user_id", authContext.UserID)
			plan = restartAtLevel1()
		case beforeBindingLevel2EvidenceStale:
			slog.WarnContext(ctx, "this ceremony names a level 2 proof from a credential the user no longer holds at that generation, restarting level 1 instead of binding a session",
				"ceremony_user_id", authContext.UserID)
			plan = restartAtLevel1()
		case beforeBindingLevel1ProofExpired:
			slog.WarnContext(ctx, "the level 1 proof in this ceremony is past the 30-minute cap, restarting level 1 instead of binding a session",
				"reason", "password_expired",
				"user_id", authContext.UserID)
			plan = restartAtLevel1()
		case beforeBindingFreshProofDisallowed:
			slog.WarnContext(ctx, "a sign-in proof in this ceremony is no longer accepted under the active policy, restarting level 1 instead of binding a session",
				"reason", "method_disallowed",
				"user_id", authContext.UserID)
			plan = restartAtLevel1()
		}
	}

	var preResolvedKeepSignedIn *ceremony.KeepSignedIn
	if _, restarts := plan.(restartPlan); !restarts &&
		!req.IsInternalAccount() &&
		settings != nil && settings.KeepSignedIn == record.KeepSignedInAsk &&
		authContext.Level1AuthCompleted && authContext.KeepSignedIn == nil {
		holdsAdmin, permErr := o.holdsAdministrativePermission(ctx, authContext.UserID)
		if permErr != nil {
			return CompletionResult{}, permErr
		}
		if !holdsAdmin {
			transition := captureRememberedBrowserTransition(authContext)
			authContext.AuthState = ceremony.AuthStateRequiresKeepSignedIn
			return CompletionResult{
				NextStep: keepSignedInStep,
				SaveErr:  saveStepTransition(browser, transition, authContext),
			}, nil
		}
		resolved := keepSignedInForLevel1Auth(settings.KeepSignedIn, authContext.KeepSignedIn, true)
		preResolvedKeepSignedIn = &resolved
	}

	if _, restarts := plan.(restartPlan); restarts {
		return restartCompletion(browser, authContext), nil
	}

	// Atomically consume any single-use pending remembered-browser opt-in or provisional skip
	// before binding so only one concurrent completion can win, bind, and advance or fall back
	// (#1172 decision 4).
	var (
		pendingOptIn *usersession.RememberedBrowserOptIn
		pendingSkip  *usersession.RememberedBrowserSkip
	)
	if authContext.RememberBrowserOptIn != nil || authContext.RememberBrowserSkip != nil {
		expected, ok := authContext.RememberBrowserExpectation()
		if !ok || (expected.Kind != ceremony.RememberBrowserWorkOptIn && expected.Kind != ceremony.RememberBrowserWorkSkip) {
			return CompletionResult{Replaced: true}, nil
		}
		consumed, consumeErr := browser.ConsumeRememberedBrowserWork(expected)
		switch {
		case errors.Is(consumeErr, ceremony.ErrCeremonyReplaced):
			return CompletionResult{Replaced: true}, nil
		case consumeErr != nil:
			return CompletionResult{}, consumeErr
		}
		authContext.ApplyConsumedRememberedBrowserWork(consumed)
		switch consumed.Kind {
		case ceremony.RememberBrowserWorkOptIn:
			if settings != nil && consumed.OptIn != nil {
				pendingOptIn = o.prepareRememberedBrowserOptIn(ctx, browser, settings, authContext, consumed.OptIn)
			}
		case ceremony.RememberBrowserWorkSkip:
			pendingSkip = o.prepareRememberedBrowserSkip(settings, client, authContext, user, consumed.Skip, browser, nowUTC(o.now))
			if pendingSkip == nil {
				return fallbackFailedSkip(browser, authContext), nil
			}
		default:
			return CompletionResult{Replaced: true}, nil
		}
	}

	var (
		boundSession *record.UserSession
		optInResult  rememberedbrowser.OptInResult
		skipResult   rememberedbrowser.NewSkipResult
	)
	switch mode := plan.(type) {
	case reuseSessionPlan:
		if req.IsInternalAccount() {
			// Internal account step-up ceremonies update a live same-user session in place without
			// replacing its KeepSignedIn persistence or issuing logout tokens (#1275).
			mode.replaceAuthentication = false
		}
		var keepSignedIn ceremony.KeepSignedIn
		if mode.replaceAuthentication {
			if preResolvedKeepSignedIn != nil {
				keepSignedIn = *preResolvedKeepSignedIn
			} else {
				var permErr error
				keepSignedIn, permErr = o.resolveKeepSignedIn(ctx, settings, authContext)
				if permErr != nil {
					return CompletionResult{}, permErr
				}
			}
			nextSession := *userSession
			nextSession.KeepSignedIn = keepSignedIn.SessionKept()
			nextIdleTimeout, nextMaxLifetime := settings.UserSessionLifetimes(&nextSession)
			if (nextIdleTimeout != idleTimeout || nextMaxLifetime != maxLifetime) &&
				!o.sessions.HasValidUserSession(userSession, nextIdleTimeout, nextMaxLifetime,
					authContext.RequestedMaxAge()) {
				// The session was valid under its pre-entry lifetimes but is not valid under the
				// lifetimes this password entry's effective persistence policy gives it, so a new
				// session replaces it instead of reusing a session that would immediately be
				// expired (#1107 decision 5). StartNewUserSession judges whether to notify the
				// replaced session's apps from the stored row's pre-entry lifetimes, without
				// max_age.
				boundSession, optInResult, skipResult, err = o.bindNewSession(ctx, browser, createSession(arrivedWithOwnSession),
					authContext, client, userSession, targetACRLevel, ipAddress, settings, activePolicy, &keepSignedIn, pendingOptIn, pendingSkip)
				break
			}
		}
		boundSession, optInResult, skipResult, err = o.bindReusedSession(ctx, browser, mode, authContext, settings, activePolicy, client, sessionIdentifier,
			targetACRLevel, ipAddress, keepSignedIn, pendingOptIn, pendingSkip)
		if mode.replaceAuthentication &&
			(errors.Is(err, usersession.ErrRememberedBrowserSessionInvalid) || errors.Is(err, usersession.ErrSessionGone)) {
			// The owned session ended, or expired under its pre-entry or proposed KeepSignedIn
			// lifetimes, between planning and acquiring its locked row. Route through the existing
			// expired-session replacement path using the already-consumed opt-in or skip without
			// spending pending work a second time (#1107 decision 5, #1172 decisions 3, 4 and 5).
			boundSession, optInResult, skipResult, err = o.bindNewSession(ctx, browser, createSession(arrivedWithOwnSession),
				authContext, client, userSession, targetACRLevel, ipAddress, settings, activePolicy, &keepSignedIn, pendingOptIn, pendingSkip)
		}
	case createSessionPlan:
		boundSession, optInResult, skipResult, err = o.bindNewSession(ctx, browser, mode, authContext, client, userSession, targetACRLevel,
			ipAddress, settings, activePolicy, preResolvedKeepSignedIn, pendingOptIn, pendingSkip)
	default:
		// restartPlan, handled above.
		return restartCompletion(browser, authContext), nil
	}
	switch {
	case errors.Is(err, usersession.ErrRememberedBrowserSkipDeclined):
		return fallbackFailedSkip(browser, authContext), nil
	case errors.Is(err, usersession.ErrRememberedBrowserReuseDeclined):
		return requireStepUpForDeniedReuse(browser, authContext), nil
	case errors.Is(err, usersession.ErrRememberedBrowserUserDisabled):
		o.auditLogger.Log(ctx, audit.EventUserDisabled, map[string]interface{}{
			"user_id": authContext.UserID,
		})
		return CompletionResult{
			ClientError: &ClientError{Client: client, Code: "access_denied", Description: userDisabledDescription},
			ClearErr:    browser.ClearAuthContext(req.CeremonyID),
		}, nil
	case errors.Is(err, usersession.ErrRememberedBrowserSessionInvalid), errors.Is(err, usersession.ErrSessionGone):
		return restartCompletion(browser, authContext), nil
	case errors.Is(err, usersession.ErrLevel1ProofExpired):
		slog.WarnContext(ctx, "the level 1 proof in this ceremony is past the 30-minute cap, restarting level 1 instead of binding a session",
			"reason", "password_expired",
			"user_id", authContext.UserID)
		return restartCompletion(browser, authContext), nil
	case errors.Is(err, signinmethods.ErrFreshProofDisallowed):
		slog.WarnContext(ctx, "a sign-in proof in this ceremony is no longer accepted under the active policy, restarting level 1 instead of binding a session",
			"reason", "method_disallowed",
			"user_id", authContext.UserID)
		return restartCompletion(browser, authContext), nil
	case errors.Is(err, signinmethods.ErrLevel2EvidenceStale):
		// decideBeforeBinding's question, asked again by the write under the user's row lock: a
		// level-2 credential removed or replaced between the two is answered as it would have been
		// there (#542, #1109 decision 6).
		slog.WarnContext(ctx, "this ceremony names a level 2 proof from a credential the user no longer holds at that generation, restarting level 1 instead of binding a session",
			"ceremony_user_id", authContext.UserID)
		return restartCompletion(browser, authContext), nil
	case errors.Is(err, usersession.ErrStaleAuthentication):
		slog.WarnContext(ctx, "a newer authentication has already reached this session, answering this ceremony as one the browser has replaced",
			"ceremony_user_id", authContext.UserID)
		return CompletionResult{Stale: true}, nil
	case errors.Is(err, ceremony.ErrCeremonyReplaced):
		return CompletionResult{Replaced: true}, nil
	case err != nil:
		return CompletionResult{}, err
	}

	if req.IsInternalAccount() {
		skipResult.Discard()
		optInResult.Discard()
		var deletionProof *AccountDeletionProof
		if req.AccountFlowID != "" {
			verifiedAt := boundSession.AuthTime.UTC()
			if authContext.AuthenticatedAt != nil && !authContext.AuthenticatedAt.IsZero() {
				verifiedAt = authContext.AuthenticatedAt.UTC()
			}
			deletionProof = &AccountDeletionProof{
				FlowID:              req.AccountFlowID,
				UserID:              boundSession.UserID,
				SessionIdentifier:   boundSession.SessionIdentifier,
				AuthStateGeneration: boundSession.AuthStateGeneration,
				VerifiedAt:          verifiedAt,
			}
		}
		return CompletionResult{
			AccountReturnPath:    req.AccountReturnPath,
			AccountDeletionProof: deletionProof,
			ClearErr:             browser.ClearAuthContext(req.CeremonyID),
		}, nil
	}

	grant := boundSession
	if authContext.AdoptedSessionAuthTime != nil {
		grant = sessionForCompletion(registry, activePolicy, boundSession, authContext)
	}
	if grant.AuthTime.IsZero() {
		authTimeErr := errs.Errorf("user session %v has no auth time", boundSession.ID)
		skipResult.Discard()
		o.compensateUnissuedOptIn(ctx, browser, authContext.UserID, optInResult, authTimeErr)
		return CompletionResult{}, authTimeErr
	}
	if skipResult.Confirmed {
		authContext.AuthMethods = boundSession.AuthMethods
	}
	projectedAuthTime := ceremony.ProjectedAuthTime(targetACRLevel, grant)
	authContext.AuthenticatedAt = &projectedAuthTime

	// Against the session this ceremony bound to, never the one the browser arrived with: the ACR is
	// the higher of the two arguments, so the arrived-with session, another user's or this user's
	// expired one, would raise the acr of a token bound to a different session (#133). A ceremony that
	// authenticated afresh has just written its target onto the session, so its ACR is the target
	// (#537).
	err = authContext.SetACRLevel(targetACRLevel, grant)
	if err != nil {
		skipResult.Discard()
		o.compensateUnissuedOptIn(ctx, browser, authContext.UserID, optInResult, err)
		return CompletionResult{}, err
	}
	if skipResult.Confirmed {
		boundSkip, ok := authContext.NewRememberBrowserBoundSkip(boundSession)
		if !ok {
			boundErr := errs.Errorf("unable to construct bound remembered-browser skip snapshot for user session %v", boundSession.ID)
			skipResult.Discard()
			return CompletionResult{}, boundErr
		}
		authContext.RememberBrowserBoundSkip = boundSkip
	}

	answer, err := routeBoundCeremony(ctx, o.database, o.scopes, authContext, client, user)
	if err != nil {
		skipResult.Discard()
		o.compensateUnissuedOptIn(ctx, browser, authContext.UserID, optInResult, err)
		return CompletionResult{}, err
	}
	completionTransition := captureRememberedBrowserTransition(authContext)
	if answer != afterBindingNoScope {
		owed, owedErr := o.legalDocuments.Owed(ctx, client, user.ID)
		if owedErr != nil {
			skipResult.Discard()
			o.compensateUnissuedOptIn(ctx, browser, authContext.UserID, optInResult, owedErr)
			return CompletionResult{}, owedErr
		}
		if len(owed) > 0 {
			authContext.AuthState = ceremony.AuthStateRequiresLegalAcceptance
			saveErr := saveStepTransition(browser, completionTransition, authContext)
			if saveErr != nil {
				skipResult.Discard()
				o.compensateUnissuedOptIn(ctx, browser, authContext.UserID, optInResult, saveErr)
			} else {
				o.publishCommittedOptIn(ctx, browser, authContext.UserID, client.ID, optInResult)
				o.publishCommittedSkip(ctx, authContext.UserID, client.ID, skipResult)
			}
			return CompletionResult{NextStep: "/auth/legal-acceptance", SaveErr: saveErr}, nil
		}
	}
	nextStep, clientError, writeErr := moveBoundCeremonyOnWithSave(answer, browser, authContext, client,
		func(ac *ceremony.AuthContext) error {
			return saveStepTransition(browser, completionTransition, ac)
		})
	if clientError != nil {
		skipResult.Discard()
		o.compensateUnissuedOptIn(ctx, browser, authContext.UserID, optInResult, writeErr)
		return CompletionResult{ClientError: clientError, ClearErr: writeErr}, nil
	}
	if writeErr != nil {
		skipResult.Discard()
		o.compensateUnissuedOptIn(ctx, browser, authContext.UserID, optInResult, writeErr)
	} else {
		o.publishCommittedOptIn(ctx, browser, authContext.UserID, client.ID, optInResult)
		o.publishCommittedSkip(ctx, authContext.UserID, client.ID, skipResult)
	}
	return CompletionResult{NextStep: nextStep, SaveErr: writeErr}, nil
}

// fallbackFailedSkip abandons a failed remembered-browser skip's tentative changes and returns the
// ceremony to ordinary factor selection (/auth/level2) without another skip in this attempt,
// keeping the valid password proof and any Stay signed in answer (#1172 decisions 4 and 5).
func fallbackFailedSkip(browser stepTransitionBrowser, authContext *ceremony.AuthContext) CompletionResult {
	transition := captureRememberedBrowserTransition(authContext)
	authContext.ClearRememberedBrowserMethod()
	authContext.RememberBrowserSkip = nil
	authContext.RememberBrowserBoundSkip = nil
	authContext.RememberBrowserSpent = false
	authContext.RememberBrowserSkipAttempted = true
	authContext.AuthState = ceremony.AuthStateRequiresLevel2
	return CompletionResult{
		NextStep: "/auth/level2",
		SaveErr:  saveStepTransition(browser, transition, authContext),
	}
}

// requireStepUpForDeniedReuse routes an adopted remembered-browser optional SSO ceremony to
// ordinary second-factor selection (/auth/level2) when locked reuse verification declines (#1172
// decision 6), leaving the valid adopted session intact for genuine step-up.
func requireStepUpForDeniedReuse(browser stepTransitionBrowser, authContext *ceremony.AuthContext) CompletionResult {
	transition := captureRememberedBrowserTransition(authContext)
	authContext.AuthState = ceremony.AuthStateRequiresLevel2
	return CompletionResult{
		NextStep: "/auth/level2",
		SaveErr:  saveStepTransition(browser, transition, authContext),
	}
}

// restartCompletion is restart route 1: the attempt is discarded with AuthContext.Restart, so the
// methods and the user carried in from a session that ended do not reach the session the second pass
// creates, and the ceremony is saved towards /auth/level1 (#140, #436).
func restartCompletion(browser stepTransitionBrowser, authContext *ceremony.AuthContext) CompletionResult {
	transition := captureRememberedBrowserTransition(authContext)
	authContext.Restart()
	return CompletionResult{NextStep: "/auth/level1", SaveErr: saveStepTransition(browser, transition, authContext)}
}

// bindReusedSession is the reuse arm: it binds the ceremony to the session the browser arrived with,
// as plan says, and answers the bound row. In order:
//
//  1. When the plan rotates (rotateIdentifier): asks whether the bind would be refused as stale
//     (#538), and refuses here, before rotating, so a stale ceremony rotates nothing; then rotates the
//     browser session's identifier (RegenerateSession).
//  2. Binds (BindUserSession), in one transaction under the session's row, which raises the
//     session's level and methods to this ceremony's or, with replaceAuthentication, writes them
//     and the password entry's effective Stay signed in choice over it, promotes the OTP
//     configuration generation when the plan says so (#1172 decision 7), and asks again whether
//     the bind is stale and whether the ceremony's code still stands.
//  3. Audits the bump.
//  4. When the plan replaces the session's authentication, the ceremony entered the password, so it
//     records the password entry's resolved Stay signed in policy (RecordKeepSignedIn), which
//     replaces the session's: the session's cookie follows the latest password entry. A single
//     sign-on entered none and leaves the session's answer as it is (#743 decision 2, #1167).
//
// The rotation comes before the bind, which commits before it returns: rotating after would leave the
// identifier the browser arrived with naming a session already at the higher level, so an identifier
// stolen at level 1 would keep working after the step-up. A failure between the two leaves a fresh
// identifier on a session not yet raised, the safe direction. The rotation lands only while the
// browser session still holds this ceremony (#579).
//
// The auth time handed to the bind is the instant the credential step captured, never the clock read
// here: auth_time is what max_age is measured against, "the last time the End-User was actively
// authenticated by the OP" (OIDC Core 1.0 section 3.1.2.1), and a tab paused after entering a
// credential must not be told it signed in just now (#252 decision 8).
func (o *Completion) bindReusedSession(ctx context.Context, browser completionBrowser, plan reuseSessionPlan,
	authContext *ceremony.AuthContext, settings *record.Settings, activePolicy signinmethods.LevelPolicy, client *record.Client, sessionIdentifier string,
	targetACRLevel record.ACRLevel, ipAddress string, keepSignedIn ceremony.KeepSignedIn,
	pendingOptIn *usersession.RememberedBrowserOptIn,
	pendingSkip *usersession.RememberedBrowserSkip) (*record.UserSession, rememberedbrowser.OptInResult, rememberedbrowser.NewSkipResult, error) {

	registry := o.registryOrDefault()
	authentication := usersession.Authentication{
		UserID:            authContext.UserID,
		AuthMethods:       authContext.AuthMethods,
		ACRLevel:          targetACRLevel,
		Level2Evidence:    level2EvidenceOf(registry, activePolicy, authContext),
		FreshLevel1Method: freshLevel1MethodOf(registry, authContext),
		// The instant the ceremony adopted the session at, nil for one that authenticated afresh. The
		// bind's ordering rule compares it with the locked row (#538).
		AdoptedAuthTime: authContext.AdoptedSessionAuthTime,
	}
	if plan.refreshAuthTime {
		authentication.AuthTime = authContext.AuthenticatedAt
	}
	req := authContext.Request()
	if plan.replaceAuthentication {
		authentication.Level1AuthTime = authContext.Level1VerifiedAt
		authentication.KeepSignedIn = keepSignedIn.SessionKept()
	} else if req.IsInternalAccount() && authContext.Level1AuthCompleted &&
		authContext.Level1VerifiedAt != nil && !authContext.Level1VerifiedAt.IsZero() {
		// Internal account step-up ceremonies that verified level 1 refresh Level1AuthTime and
		// clear any remembered-browser marker in place while preserving KeepSignedIn (#1275).
		authentication.Level1AuthTime = authContext.Level1VerifiedAt
	}

	if plan.rotateIdentifier {
		stale, err := o.sessions.AuthenticationIsStale(ctx, sessionIdentifier, authentication)
		if err != nil {
			return nil, rememberedbrowser.OptInResult{}, rememberedbrowser.NewSkipResult{}, err
		}
		if stale {
			return nil, rememberedbrowser.OptInResult{}, rememberedbrowser.NewSkipResult{}, errs.WithStack(usersession.ErrStaleAuthentication)
		}
		if err = browser.RegenerateSession(authContext.Request().CeremonyID, authContext.UserID); err != nil {
			return nil, rememberedbrowser.OptInResult{}, rememberedbrowser.NewSkipResult{}, err
		}
	}

	var level2Generation *int64
	if plan.promoteLevel2Generation {
		level2Generation = authContext.Level2Generation
	}

	isMarkedOptionalReuse := !plan.replaceAuthentication &&
		targetACRLevel == record.ACRLevel2Optional &&
		ceremony.HasRememberedBrowserMethod(authContext.AuthMethods)

	bindClientID := sessionBindClientID(authContext, client)
	auditClientID := int64(0)
	if client != nil {
		auditClientID = client.ID
	}

	var (
		boundSession *record.UserSession
		optInResult  rememberedbrowser.OptInResult
		skipResult   rememberedbrowser.NewSkipResult
		err          error
	)
	switch {
	case pendingOptIn != nil:
		device := browser.Device()
		optIn := *pendingOptIn
		optIn.BrowserName = device.Name
		optIn.BrowserOS = device.OS
		boundSession, optInResult, err = o.sessions.BindUserSessionWithOptIn(ctx, sessionIdentifier, bindClientID,
			authentication, plan.replaceAuthentication, level2Generation, ipAddress, &optIn)
	case pendingSkip != nil:
		boundSession, skipResult, err = o.sessions.BindUserSessionWithSkip(ctx, sessionIdentifier, bindClientID,
			authentication, plan.replaceAuthentication, level2Generation, ipAddress, pendingSkip)
	case isMarkedOptionalReuse:
		presentedSecret, _ := browser.ReadRememberedBrowserCookie()
		settingsID := int64(0)
		if settings != nil {
			settingsID = settings.ID
		}
		boundSession, err = o.sessions.BindUserSessionWithReuse(ctx, sessionIdentifier, bindClientID,
			authentication, ipAddress, &usersession.RememberedBrowserReuse{
				SettingsID:      settingsID,
				Policy:          o.rememberBrowser,
				AuthContext:     *authContext,
				PresentedSecret: presentedSecret,
				RequestedMaxAge: authContext.RequestedMaxAge(),
			})
	default:
		boundSession, err = o.sessions.BindUserSession(ctx, sessionIdentifier, bindClientID, authentication,
			plan.replaceAuthentication, level2Generation, ipAddress)
	}
	if err != nil {
		return nil, rememberedbrowser.OptInResult{}, rememberedbrowser.NewSkipResult{}, err
	}

	o.auditLogger.Log(ctx, audit.EventBumpedUserSession, withOptionalClientID(map[string]interface{}{
		"user_id": authContext.UserID,
	}, client))
	rememberedbrowser.LogSignInRemovals(ctx, o.auditLogger, authContext.UserID, auditClientID, optInResult.AuditRemovals)

	if plan.replaceAuthentication {
		if err = browser.RecordKeepSignedIn(authContext.Request().CeremonyID, keepSignedIn); err != nil {
			skipResult.Discard()
			o.compensateUnissuedOptIn(ctx, browser, authContext.UserID, optInResult, err)
			return nil, rememberedbrowser.OptInResult{}, rememberedbrowser.NewSkipResult{}, err
		}
	}
	return boundSession, optInResult, skipResult, nil
}

// bindNewSession is the create arm: it starts a new session for the ceremony, binds it to the
// browser session and answers it. In order:
//
//  1. Confirms the browser session still holds this ceremony (ConfirmCeremony). Everything after
//     this ends or deletes something, and a ceremony the browser abandoned for a newer sign-in must
//     do none of it: it would revoke another user's grants, or delete the session a newer SSO
//     ceremony adopted (#579 decision 4).
//  2. When the plan says the arrived-with session is another user's: terminates it with its codes
//     and refresh tokens (revocation.TerminateUserSessionTx), then audits the handover, the deletion
//     and the termination, in that order and after the commit.
//  3. Reads the browser's device and starts the new session (StartNewUserSession), replacing the
//     arrived-with one when it is this user's. The start commits before it returns.
//  4. Rotates the browser session's identifier, writing the new session into it with the password
//     entry's resolved Stay signed in policy (#743 decision 2, #1167), on condition it still
//     holds this ceremony (RegenerateSessionAndBind). A failure abandons the new session
//     (AbandonUserSession): a ceremony the browser replaced meanwhile is Replaced, any other failure
//     an error.
//  5. Once bound, writes the device cookie.
//  6. Audits every session the start removed, whether or not the binding then failed, since their
//     deletion committed, telling the apps of each one that was still valid (#784 decision 1), then
//     the new session.
//
// The rotation comes after the start's commit, and this is the fixation defence of the create arm:
// no identifier that existed before the sign-in names the session it produced (#266). It cannot join
// the start's transaction, whose deadlock rerun would write Set-Cookie twice, hence the compensating
// delete (#198). The reuse arm, in bindReusedSession, rotates before its bind instead.
//
// A failed termination is returned before anything is created, with the browser still holding the
// old session: the fail-closed direction.
func (o *Completion) bindNewSession(ctx context.Context, browser completionBrowser, plan createSessionPlan,
	authContext *ceremony.AuthContext, client *record.Client, userSession *record.UserSession,
	targetACRLevel record.ACRLevel, ipAddress string, settings *record.Settings, activePolicy signinmethods.LevelPolicy,
	resolvedKeepSignedIn *ceremony.KeepSignedIn,
	pendingOptIn *usersession.RememberedBrowserOptIn,
	pendingSkip *usersession.RememberedBrowserSkip) (*record.UserSession, rememberedbrowser.OptInResult, rememberedbrowser.NewSkipResult, error) {

	ceremonyID := authContext.Request().CeremonyID
	if err := browser.ConfirmCeremony(ceremonyID); err != nil {
		return nil, rememberedbrowser.OptInResult{}, rememberedbrowser.NewSkipResult{}, err
	}

	var keepSignedIn ceremony.KeepSignedIn
	if resolvedKeepSignedIn != nil {
		keepSignedIn = *resolvedKeepSignedIn
	} else {
		var err error
		keepSignedIn, err = o.resolveKeepSignedIn(ctx, settings, authContext)
		if err != nil {
			return nil, rememberedbrowser.OptInResult{}, rememberedbrowser.NewSkipResult{}, err
		}
	}

	// The browser changed hands, so the session it carried is ended rather than left orphaned with
	// its refresh tokens working. StartNewUserSession sweeps only the new user's sessions, so it would
	// never reach this one. Both sweeps key on the session identifier, so the previous user's other
	// devices are untouched (#133).
	if plan.terminatesForeignSession() {
		if err := o.terminateForeignSession(ctx, settings, authContext, client, userSession); err != nil {
			return nil, rememberedbrowser.OptInResult{}, rememberedbrowser.NewSkipResult{}, err
		}
	}

	// The browser's own session, when it is this user's, is the one this sign-in replaces. Nothing it
	// authorized is revoked, the policy for a same-user sign-in (#133, #243). A foreign session was
	// terminated above and is not passed.
	var replacing *record.UserSession
	if plan.replacesOwnSession() {
		replacing = userSession
	}

	device := browser.Device()

	// AuthenticatedAt is always set here: decideCompletion takes this arm only with
	// Level1AuthCompleted, and the password step sets both. StartNewUserSession refuses a nil or
	// zero instant rather than invent one (#252 decision 8).
	registry := o.registryOrDefault()
	auth := usersession.Authentication{
		UserID:            authContext.UserID,
		AuthMethods:       authContext.AuthMethods,
		ACRLevel:          targetACRLevel,
		AuthTime:          authContext.AuthenticatedAt,
		Level1AuthTime:    authContext.Level1VerifiedAt,
		KeepSignedIn:      keepSignedIn.SessionKept(),
		Level2Evidence:    level2EvidenceOf(registry, activePolicy, authContext),
		FreshLevel1Method: freshLevel1MethodOf(registry, authContext),
	}

	bindClientID := sessionBindClientID(authContext, client)
	auditClientID := int64(0)
	if client != nil {
		auditClientID = client.ID
	}

	var (
		newSession      *record.UserSession
		removedSessions []usersession.Removal
		optInResult     rememberedbrowser.OptInResult
		skipResult      rememberedbrowser.NewSkipResult
		err             error
	)
	switch {
	case pendingOptIn != nil:
		optIn := *pendingOptIn
		optIn.BrowserName = device.Name
		optIn.BrowserOS = device.OS
		newSession, removedSessions, optInResult, err = o.sessions.StartNewUserSessionWithOptIn(ctx, bindClientID,
			auth, authContext.AuthStateGeneration, authContext.Level2Generation, device, ipAddress, replacing, settings, &optIn)
	case pendingSkip != nil:
		newSession, removedSessions, skipResult, err = o.sessions.StartNewUserSessionWithSkip(ctx, bindClientID,
			auth, authContext.AuthStateGeneration, authContext.Level2Generation, device, ipAddress, replacing, settings, pendingSkip)
	default:
		newSession, removedSessions, err = o.sessions.StartNewUserSession(ctx, bindClientID,
			auth, authContext.AuthStateGeneration, authContext.Level2Generation, device, ipAddress, replacing, settings)
	}
	if err == nil {
		rememberedbrowser.LogSignInRemovals(ctx, o.auditLogger, authContext.UserID, auditClientID, optInResult.AuditRemovals)
		if rotateErr := browser.RegenerateSessionAndBind(ceremonyID, authContext.UserID,
			newSession.SessionIdentifier, keepSignedIn); rotateErr != nil {
			skipResult.Discard()
			skipResult = rememberedbrowser.NewSkipResult{}
			o.compensateUnissuedOptIn(ctx, browser, authContext.UserID, optInResult, rotateErr)
			optInResult = rememberedbrowser.OptInResult{}
			err = o.sessions.AbandonUserSession(ctx, newSession,
				errs.Wrap(rotateErr, "unable to rotate the browser session identifier"))
		} else {
			_, maxLifetimeInSeconds := settings.UserSessionLifetimes(newSession)
			browser.WriteDeviceCookie(device.Identifier, maxLifetimeInSeconds)
		}
	}

	for _, removal := range removedSessions {
		// The removed session's own user, which a same-device sweep can tell from the user signing
		// in.
		o.auditLogger.Log(ctx, audit.EventDeletedUserSession, map[string]interface{}{
			"user_session_id": removal.Session.ID,
			"user_id":         removal.Session.UserID,
			"logged_in_user":  "",
			"reason":          removal.Reason,
		})
		// The apps of a removed session still valid, after its event (#784 decision 1).
		o.logoutTokens.Send(ctx, settings.Issuer, removal.LogoutDeliveries)
	}
	if err != nil {
		skipResult.Discard()
		return nil, rememberedbrowser.OptInResult{}, rememberedbrowser.NewSkipResult{}, err
	}

	o.auditLogger.Log(ctx, audit.EventStartedNewUserSession, withOptionalClientID(map[string]interface{}{
		"user_id": authContext.UserID,
	}, client))
	return newSession, optInResult, skipResult, nil
}

// prepareRememberedBrowserOptIn builds the pre-transaction opt-in bundle for a consumed pending
// opt-in, reading any strictly formatted __Host-authserver_remembered cookie and discovering an
// opaque predecessor hint before opening the binding transaction (#1169 decisions 5 and 7, #1172
// decisions 3 and 5). Any lookup failure logs a redacted warning and returns a SuppressCreation
// bundle so entry rotation and creation are suppressed while the locked post-wait password cap
// and unmodified session lifetime checks remain active for both reuse and replacement.
func (o *Completion) prepareRememberedBrowserOptIn(ctx context.Context, browser completionBrowser,
	settings *record.Settings, authContext *ceremony.AuthContext,
	consumed *ceremony.RememberBrowserOptIn) *usersession.RememberedBrowserOptIn {

	if consumed == nil || !consumed.ValidForContext(authContext) {
		return nil
	}

	var (
		predecessor      rememberedbrowser.PredecessorHint
		suppressCreation bool
	)
	if presentedSecret, hasCookie := browser.ReadRememberedBrowserCookie(); hasCookie {
		policy := rememberedbrowser.Policy{
			Enabled:      settings.RememberBrowserEnabled,
			LifetimeDays: settings.RememberBrowserLifetimeDays,
		}
		if policy.Validate() == nil && policy.Enabled {
			hint, err := rememberedbrowser.DiscoverPredecessorHint(ctx, o.database, presentedSecret, policy, nowUTC(o.now))
			if err != nil {
				slog.WarnContext(ctx, "unable to look up remembered-browser predecessor, finishing OTP sign-in without remembering",
					"user_id", authContext.UserID, "error", err)
				suppressCreation = true
			} else {
				predecessor = hint
			}
		}
	}

	settingsID := settings.ID
	if settingsID <= 0 {
		settingsID = 1
	}

	return &usersession.RememberedBrowserOptIn{
		SettingsID:       settingsID,
		Policy:           o.rememberBrowser,
		Request:          authContext.Request(),
		OptIn:            consumed,
		Predecessor:      predecessor,
		SuppressCreation: suppressCreation,
	}
}

// prepareRememberedBrowserSkip builds the pre-transaction skip bundle for a consumed single-use
// provisional skip, verifying the opaque skip reference, freshly presented
// __Host-authserver_remembered cookie, and PurposeNewSkip policy before entering session binding
// (#1169 decision 6, #1172 decisions 4 and 5). Any refusal returns nil so the caller falls back
// to ordinary factor selection without modifying any session.
func (o *Completion) prepareRememberedBrowserSkip(settings *record.Settings, client *record.Client,
	authContext *ceremony.AuthContext, user *record.User, consumed *ceremony.RememberBrowserSkip,
	browser completionBrowser, now time.Time) *usersession.RememberedBrowserSkip {

	if settings == nil || client == nil || user == nil ||
		consumed == nil || !consumed.ValidForContext(authContext) {
		return nil
	}
	var ref rememberedbrowser.SkipReference
	if err := consumed.Reference.Decode(&ref); err != nil || !ref.IsSelected() {
		return nil
	}
	presentedSecret, hasCookie := browser.ReadRememberedBrowserCookie()
	if !hasCookie || presentedSecret.IsZero() {
		return nil
	}
	decision := o.rememberBrowser.Evaluate(rememberbrowser.EvaluationInput{
		Purpose:          rememberbrowser.PurposeNewSkip,
		Now:              now,
		Settings:         settings,
		Client:           client,
		AuthContext:      authContext,
		User:             user,
		OTPSetupRequired: false,
		Entry: rememberbrowser.EntryEvidence{
			Present: true,
			Valid:   true,
			UserID:  user.ID,
		},
	})
	if !decision.Allowed {
		return nil
	}
	settingsID := settings.ID
	if settingsID <= 0 {
		settingsID = 1
	}
	return &usersession.RememberedBrowserSkip{
		SettingsID:      settingsID,
		Policy:          o.rememberBrowser,
		AuthContext:     *authContext,
		Reference:       ref,
		PresentedSecret: presentedSecret,
	}
}

// publishCommittedSkip completes post-save monotonic last-use bookkeeping via
// rememberedbrowser.PublishSkipLastUse and emits remembered_browser_used once after a confirmed
// new skip commits and the final browser save leaving completion succeeds, even when last-use
// bookkeeping fails (#1169 decision 6, #1172 decisions 4 and 9).
func (o *Completion) publishCommittedSkip(ctx context.Context, userID, clientID int64,
	skipResult rememberedbrowser.NewSkipResult) {

	if !skipResult.Confirmed {
		skipResult.Discard()
		return
	}
	if _, err := rememberedbrowser.PublishSkipLastUse(ctx, o.database, skipResult, true, nil); err != nil {
		slog.ErrorContext(ctx, "unable to record remembered-browser last use after confirmed skip",
			"user_id", userID, "error", err)
	}
	rememberedbrowser.LogUsed(ctx, o.auditLogger, userID, clientID)
}

// publishCommittedOptIn emits the single Set-Cookie header once after commit, rotation/persistence
// updates, and the successful final save leaving completion, and emits remembered_browser_created
// only when the cookie was published (#1169 decision 6, #1172 decisions 4 and 9).
func (o *Completion) publishCommittedOptIn(ctx context.Context, browser completionBrowser,
	userID, clientID int64, optInResult rememberedbrowser.OptInResult) {

	if !optInResult.Created {
		optInResult.Discard()
		return
	}
	published, cleanupErr := browser.PublishRememberedBrowserOptIn(ctx, userID, optInResult, true, nil)
	if cleanupErr != nil {
		slog.ErrorContext(ctx, "unable to clean up unissued remembered-browser entry",
			"user_id", userID, "error", cleanupErr)
	}
	if published {
		rememberedbrowser.LogCreated(ctx, o.auditLogger, userID, clientID)
	}
}

// compensateUnissuedOptIn withholds the cookie, discards the transient secret, and cleans up
// exactly the newly committed unissued row after a known post-commit failure, leaving committed
// removals effective and safely logging any cleanup error (#1169 decision 6, #1172 decision 4).
func (o *Completion) compensateUnissuedOptIn(ctx context.Context, browser completionBrowser,
	userID int64, optInResult rememberedbrowser.OptInResult, cause error) {

	if !optInResult.Created {
		optInResult.Discard()
		return
	}
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), rememberedBrowserCleanupTimeout)
	defer cancel()
	_, cleanupErr := browser.PublishRememberedBrowserOptIn(cleanupCtx, userID, optInResult, false, cause)
	if cleanupErr != nil {
		slog.ErrorContext(ctx, "unable to clean up unissued remembered-browser entry after post-commit failure",
			"user_id", userID, "error", cleanupErr)
	}
}

// terminateForeignSession ends userSession, another user's that the browser arrived with, with its
// codes and refresh tokens (revocation.TerminateUserSessionTx), then audits the handover, the deletion
// and the termination, in that order and after the commit, and then tells the session's apps. The
// create arm calls it before it starts the new session, and a sign-in refused for the id_token_hint
// calls it in place of the create arm, since that browser changed hands too (#133, #535).
//
// The apps are told only when the session was still within its idle timeout and maximum lifetime
// under settings, whatever max_age the ceremony asked for: a session that merely expired tells
// nobody (#784 decision 1). The tokens' iss is settings' issuer.
func (o *Completion) terminateForeignSession(ctx context.Context, settings *record.Settings,
	authContext *ceremony.AuthContext, client *record.Client, userSession *record.UserSession) error {

	idleTimeout, maxLifetime := settings.UserSessionLifetimes(userSession)
	live := o.sessions.HasValidUserSession(userSession, idleTimeout, maxLifetime, nil)
	terminationResult, err := revocation.TerminateUserSessionTx(ctx, o.database, userSession, live)
	if err != nil {
		return err
	}

	// The handover comes first, as the reason for the other two, and attests the ending, not a
	// replacement: started_new_user_session attests that, so its absence after this event shows a
	// handover that did not complete (#133). No event names logged_in_user: the only identity in
	// scope is the cookie's, which is still the user being terminated, and the actor is this
	// event's user_id.
	o.auditLogger.Log(ctx, audit.EventCrossUserSessionReplaced, withOptionalClientID(map[string]interface{}{
		"user_id":                     authContext.UserID,
		"previous_user_id":            userSession.UserID,
		"previous_session_identifier": userSession.SessionIdentifier,
	}, client))
	// deleted_user_session beside terminated_user_session, the pair every caller of
	// TerminateUserSessionTx writes (#129 decision 9).
	o.auditLogger.Log(ctx, audit.EventDeletedUserSession, map[string]interface{}{
		"user_session_id": userSession.ID,
		"user_id":         userSession.UserID,
		"logged_in_user":  "",
		"reason":          audit.DeletedUserSessionReplacedByOtherUser,
	})
	revocation.LogTerminatedUserSession(ctx, o.auditLogger, userSession, "", terminationResult)
	o.logoutTokens.Send(ctx, settings.Issuer, terminationResult.LogoutDeliveries)
	return nil
}

// holdsAdministrativePermission reports whether userID holds any of the auth server's
// administrative permissions—directly, through a role, or through a group—using the single
// administrative set from core/builtin through permissions.IsAdministrativeScope (#778, #1107
// decision 7, #1116 decision 10, #1117).
func (o *Completion) holdsAdministrativePermission(ctx context.Context, userID int64) (bool, error) {
	scopes, err := o.database.GetUserPermissionScopes(ctx, nil, userID)
	if err != nil {
		return false, err
	}
	for _, scope := range scopes {
		if permissions.IsAdministrativeScope(scope) {
			return true, nil
		}
	}
	return false, nil
}

// resolveKeepSignedIn resolves the effective Stay signed in policy for a password entry
// against the user's current administrative permissions and the deployment's current Keep users
// signed in mode (#778, #1107 decision 7, #1167).
func (o *Completion) resolveKeepSignedIn(ctx context.Context, settings *record.Settings,
	authContext *ceremony.AuthContext) (ceremony.KeepSignedIn, error) {

	holdsAdmin, err := o.holdsAdministrativePermission(ctx, authContext.UserID)
	if err != nil {
		return ceremony.KeepSignedIn{}, err
	}
	var mode record.KeepSignedIn
	if settings != nil {
		mode = settings.KeepSignedIn
	}
	return keepSignedInForLevel1Auth(mode, authContext.KeepSignedIn, holdsAdmin), nil
}

// keepSignedInForLevel1Auth turns a fresh level-1 authentication's Stay signed in answer into
// what the user session and browser session record under mode (#778, #1107 decision 7, #1167):
//
//   - an administrator's session is always recorded as false and marked NeverOutlives so the
//     cookie ends with the browser under every mode;
//   - outside KeepSignedInAsk (Let each user choose), any carried answer is discarded (Answer nil,
//     NeverOutlives false) so user_sessions.keep_signed_in is false, any prior browser answer and
//     administrator mark are cleared, and switching back to Ask cannot revive a stale choice;
//   - under KeepSignedInAsk, a non-administrator keeps their answer with NeverOutlives false so
//     any earlier administrator mark is cleared.
func keepSignedInForLevel1Auth(mode record.KeepSignedIn, answer *bool, holdsAdminPermission bool) ceremony.KeepSignedIn {
	if holdsAdminPermission {
		return ceremony.KeepSignedIn{NeverOutlives: true}
	}
	if mode != record.KeepSignedInAsk {
		return ceremony.KeepSignedIn{}
	}
	return ceremony.KeepSignedIn{Answer: answer}
}

// level2EvidenceOf is the ceremony's claimed level-2 evidence under the request's active policy:
// whether this ceremony verified a fresh second-step method or adopted level-2 proof from an
// existing session, the level-2 configuration generation adopted from the session or recorded when
// the proof was verified, the active usable policy, and any level-2 method verified freshly during
// this ceremony (#542, #1109 decision 6, #1110 decision 1).
//
// A fresh level-1-only proof of a dual-level method (such as email_code allowed at both levels)
// produces no FreshMethods and does not claim level-2 evidence; adopted session evidence
// (!Level1AuthCompleted) still uses ClaimsLevel2WithRegistry so existing session generation checks
// apply.
func level2EvidenceOf(registry *signinmethods.Registry, policy signinmethods.LevelPolicy,
	authContext *ceremony.AuthContext) signinmethods.Level2Evidence {
	if registry == nil {
		registry = signinmethods.Default()
	}
	policyCopy := policy
	freshMethods := registry.FreshLevel2Methods(
		authContext.FreshLevel1Method,
		authContext.FreshLevel2Method,
		authContext.Level1AuthCompleted,
		authContext.AuthMethods,
	)
	claimed := len(freshMethods) > 0
	if !authContext.Level1AuthCompleted && !claimed {
		claimed = authContext.ClaimsLevel2WithRegistry(registry)
	}
	return signinmethods.Level2Evidence{
		Claimed:      claimed,
		Generation:   authContext.Level2EvidenceGeneration,
		Policy:       &policyCopy,
		FreshMethods: freshMethods,
	}
}

// freshLevel1MethodOf returns the level-1 method verified freshly in authContext, or empty when
// level 1 was not verified freshly in this ceremony (#1110 decision 1).
func freshLevel1MethodOf(registry *signinmethods.Registry, authContext *ceremony.AuthContext) string {
	if authContext == nil || !authContext.Level1AuthCompleted {
		return ""
	}
	if authContext.FreshLevel1Method != "" {
		return authContext.FreshLevel1Method
	}
	if registry == nil {
		registry = signinmethods.Default()
	}
	fields := strings.Fields(authContext.AuthMethods)
	for _, token := range fields {
		if m, ok := registry.Method(token); ok && m.AllowsLevel(signinmethods.Level1) {
			return token
		}
	}
	if len(fields) > 0 {
		return fields[0]
	}
	return ""
}

// sessionBindClientID returns the client row ID to record in user_session_clients when binding or
// starting a session: 0 for every internal account ceremony (both client-launched cards and direct
// Hub sign-ins, since no OAuth token is issued and the referring client must not be added to
// user_session_clients or receive back-channel logout tokens for an unissued sid), and client.ID
// for normal OAuth ceremonies (#1275).
func sessionBindClientID(authContext *ceremony.AuthContext, client *record.Client) int64 {
	req := authContext.Request()
	if req.IsInternalAccount() || client == nil {
		return 0
	}
	return client.ID
}

// withOptionalClientID adds "client_id" to a session audit detail map when client is non-nil
// (OAuth ceremonies and client-launched account cards) and leaves it omitted for direct Hub
// sign-ins where there is no client row, never writing client_id: 0 (#1275).
func withOptionalClientID(details map[string]interface{}, client *record.Client) map[string]interface{} {
	if client != nil {
		details["client_id"] = client.ID
	}
	return details
}
