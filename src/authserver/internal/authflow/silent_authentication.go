package authflow

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/ceremony"
	"github.com/leodip/goiabada/authserver/internal/oidc"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/rememberbrowser"
	"github.com/leodip/goiabada/authserver/internal/rememberedbrowser"
	"github.com/leodip/goiabada/authserver/internal/signinmethods"
	"github.com/leodip/goiabada/authserver/internal/usersession"
	"github.com/leodip/goiabada/core/errs"
)

// silentAuthenticationDatabase is what SilentAuthentication reads: the browser's user session with
// its user, any remembered-browser entry matching a presented cookie digest for optional reuse
// routing, and the user's consent to the client. data.Database satisfies it.
type silentAuthenticationDatabase interface {
	rememberedBrowserLookupDatabase
	GetUserSessionBySessionIdentifier(ctx context.Context, tx *sql.Tx, sessionIdentifier string) (*record.UserSession, error)
	UserSessionLoadUser(ctx context.Context, tx *sql.Tx, userSession *record.UserSession) error
	GetConsentByUserIDAndClientID(ctx context.Context, tx *sql.Tx, userID int64, clientID int64) (*record.UserConsent, error)
}

// silentAuthenticationSessions is what SilentAuthentication asks of the user sessions: whether the
// browser's is valid, the ordinary bump of an unmarked or level 1 reuse, and the locked reuse bump
// of a remembered-browser marked optional session (#1172 decision 6). *usersession.Manager satisfies
// it.
type silentAuthenticationSessions interface {
	sessionValidity
	BumpUserSession(ctx context.Context, sessionIdentifier string, clientID int64,
		authMethods string, acrLevel record.ACRLevel, ipAddress string) (*record.UserSession, error)
	BindUserSessionWithReuse(ctx context.Context, sessionIdentifier string, clientID int64,
		authentication usersession.Authentication, ipAddress string,
		reuse *usersession.RememberedBrowserReuse) (*record.UserSession, error)
}

// SilentAuthentication is GET /auth/authorize for a request carrying prompt=none (OIDC Core 1.0
// section 3.1.2.1), once the request is accepted: it answers the client without showing the
// browser anything, either with an error or by sending the ceremony straight to /auth/issue on the
// browser's session. Authorization.Run hands it such a request; the route table builds one and gives
// it to NewAuthorization.
type SilentAuthentication struct {
	database        silentAuthenticationDatabase
	sessions        silentAuthenticationSessions
	scopes          scopeFilter
	auditLogger     auditLogger
	legalDocuments  legalDocumentsOwed
	rememberBrowser rememberbrowser.SignInPolicy
	registry        *signinmethods.Registry
	now             func() time.Time
}

// NewSilentAuthentication builds the operation over the database, the user sessions, the scope
// filter, the audit log, the legal documents, and the trusted remembered-browser sign-in policy.
func NewSilentAuthentication(database silentAuthenticationDatabase, sessions silentAuthenticationSessions,
	scopes scopeFilter, auditLogger auditLogger, legalDocuments legalDocumentsOwed,
	rememberBrowser rememberbrowser.SignInPolicy) *SilentAuthentication {

	return &SilentAuthentication{
		database:        database,
		sessions:        sessions,
		scopes:          scopes,
		auditLogger:     auditLogger,
		legalDocuments:  legalDocuments,
		rememberBrowser: rememberBrowser,
		registry:        signinmethods.Default(),
	}
}

// WithRegistry configures the sign-in method registry; nil uses signinmethods.Default().
func (o *SilentAuthentication) WithRegistry(registry *signinmethods.Registry) *SilentAuthentication {
	if registry == nil {
		registry = signinmethods.Default()
	}
	o.registry = registry
	o.rememberBrowser = o.rememberBrowser.WithRegistry(registry)
	return o
}

func (o *SilentAuthentication) registryOrDefault() *signinmethods.Registry {
	if o != nil && o.registry != nil {
		return o.registry
	}
	return signinmethods.Default()
}

// WithNow configures the clock SilentAuthentication uses for read-only remembered-browser reuse
// evaluation; nil uses time.Now().UTC().
func (o *SilentAuthentication) WithNow(now func() time.Time) *SilentAuthentication {
	o.now = now
	return o
}

// SilentAuthenticationResult is what SilentAuthentication.Run did. When Refusal is nil, the
// ceremony was saved in ready_to_issue_code.
type SilentAuthenticationResult struct {
	// Refusal is the error the client is answered with. The ceremony ends with it: it was never
	// stored, whatever sign-in the browser holds is left as it was (#246), and no session was bumped.
	Refusal *ClientError

	// SaveErr is the failure of the save that sends the ceremony to /auth/issue. The handler
	// redirects there only when it is nil, and answers 500 otherwise.
	SaveErr error
}

// Run, in order:
//
//  1. Decides from the ceremony and its client (decideSilentAuthentication), loading each fact it
//     asks for, once: the browser's user session by sessionIdentifier with its user, its validity
//     with and without max_age, the scope narrowed to what the user holds, whether the user owes the
//     acceptance step a legal document for the client, and the user's consent to the client. A failed read is returned as an error, never taken for "no session" or "no
//     consent", so a database fault is no login_required or consent_required.
//  2. A refusal: records user_disabled when it is for a disabled account and returns Refusal.
//     Nothing past the check that refused is read, and nothing is written, so a silent request
//     refused in a browser holding a sign-in in progress leaves that sign-in alone (#246).
//  3. Otherwise adopts the session onto the ceremony, with the narrowed scope and the session's
//     AuthTime as the ceremony's AuthenticatedAt. A session with a zero AuthTime is returned as an
//     error before anything is written: no auth_time is invented for it (#580 decision 5).
//  4. Sets the ceremony's ACR to the higher of the target and the session's, bumps the session and
//     records bumped_user_session after it.
//  5. Saves the ceremony in ready_to_issue_code, skipping every hop between.
//
// settings are the request's, for the session's idle timeout and maximum lifetime. ipAddress is the
// browser's, which the bump records on the session.
//
// The bump passes no methods and no level: the session is reused only when it already holds the
// level asked for, so its own were all it could pass, and writing them back would undo a removal
// of the user's authenticator that lowered the session after it was read here (#542).
func (o *SilentAuthentication) Run(ctx context.Context, browser authorizeBrowser,
	settings *record.Settings, authContext *ceremony.AuthContext, client *record.Client, sessionIdentifier string,
	ipAddress string) (SilentAuthenticationResult, error) {

	registry := o.registryOrDefault()
	resolvedPolicy := registry.ResolvePolicy(ctx, settings).ForClient(client)
	usablePolicy := resolvedPolicy.Usable

	requestedMaxAge := authContext.RequestedMaxAge()
	facts := silentAuthenticationFacts{
		PolicyUnusable:    !resolvedPolicy.IsUsable(),
		Registry:          registry,
		Policy:            &usablePolicy,
		MaxAgeRequested:   requestedMaxAge != nil,
		HintSubject:       authContext.Request().IDTokenHintSub,
		Target:            authContext.GetTargetACRLevel(client.DefaultACRLevel),
		ConsentRequired:   client.ConsentRequired,
		ClientIdentifier:  client.ClientIdentifier,
		IsPublic:          client.IsPublic,
		TrustedFirstParty: client.TrustedFirstParty,
		RemembersConsent:  client.RemembersConsent(),
	}

	var (
		presentedSecret rememberedbrowser.Secret
		hasCookie       bool
		cookieRead      bool
	)

	answer, need := decideSilentAuthentication(facts)
	for need != silentFactNone {
		switch need {
		case silentFactSession:
			userSession, err := o.database.GetUserSessionBySessionIdentifier(ctx, nil, sessionIdentifier)
			if err != nil {
				return SilentAuthenticationResult{}, err
			}
			if userSession != nil {
				err = o.database.UserSessionLoadUser(ctx, nil, userSession)
				if err != nil {
					return SilentAuthenticationResult{}, err
				}
			}
			facts.SessionLoaded = true
			facts.Session = userSession

		case silentFactValidity:
			idleTimeout, maxLifetime := settings.UserSessionLifetimes(facts.Session)
			grant := ceremony.SessionForGrant(registry, usablePolicy, facts.Session)
			valid := o.sessions.HasValidUserSession(grant, idleTimeout, maxLifetime, requestedMaxAge)
			facts.SessionValid = &valid

		case silentFactValidityWithoutMaxAge:
			idleTimeout, maxLifetime := settings.UserSessionLifetimes(facts.Session)
			valid := o.sessions.HasValidUserSession(facts.Session, idleTimeout, maxLifetime, nil)
			facts.SessionValidWithoutMaxAge = &valid

		case silentFactRememberedBrowserReuse:
			presentedSecret, hasCookie = browser.ReadRememberedBrowserCookie()
			cookieRead = true
			allowed := evaluateRememberedBrowserReuseReadOnly(ctx, o.database, o.rememberBrowser,
				settings, client, authContext, &facts.Session.User, facts.Session,
				presentedSecret, hasCookie, nowUTC(o.now))
			facts.RememberedBrowserReuseAllowed = &allowed

		case silentFactEffectiveScope:
			effectiveScope, err := o.scopes.FilterOutScopesWhereUserIsNotAuthorized(ctx, authContext.Scope,
				&facts.Session.User)
			if err != nil {
				return SilentAuthenticationResult{}, err
			}
			facts.EffectiveScope = &effectiveScope

		case silentFactLegalDocuments:
			owed, err := o.legalDocuments.Owed(ctx, client, facts.Session.User.ID)
			if err != nil {
				return SilentAuthenticationResult{}, err
			}
			owes := len(owed) > 0
			facts.LegalDocumentsOwed = &owes

		case silentFactConsent:
			consent, err := o.database.GetConsentByUserIDAndClientID(ctx, nil, facts.Session.User.ID, client.ID)
			if err != nil {
				return SilentAuthenticationResult{}, err
			}
			facts.ConsentLoaded = true
			facts.Consent = consent
		}
		answer, need = decideSilentAuthentication(facts)
	}

	if answer.ErrorCode != "" {
		if answer.UserDisabled {
			o.auditLogger.Log(ctx, audit.EventUserDisabled, map[string]interface{}{
				"user_id": facts.Session.UserID,
			})
		}
		return SilentAuthenticationResult{
			Refusal: &ClientError{Client: client, Code: answer.ErrorCode, Description: answer.ErrorDescription},
		}, nil
	}

	userSession := facts.Session
	authContext.AdoptSession(userSession)
	grant := ceremony.SessionForGrant(registry, usablePolicy, userSession)
	authContext.AuthMethods = grant.AuthMethods
	authContext.SetScope(*facts.EffectiveScope)
	if grant.AuthTime.IsZero() {
		return SilentAuthenticationResult{}, errs.Errorf("user session %v has no auth time", userSession.ID)
	}
	projectedAuthTime := ceremony.ProjectedAuthTime(facts.Target, grant)
	authContext.AuthenticatedAt = &projectedAuthTime

	err := authContext.SetACRLevel(facts.Target, grant)
	if err != nil {
		return SilentAuthenticationResult{}, err
	}

	if facts.Target == record.ACRLevel2Optional && ceremony.HasRememberedBrowserMethod(userSession.AuthMethods) {
		if !cookieRead {
			presentedSecret, _ = browser.ReadRememberedBrowserCookie()
		}
		adoptedAt := userSession.AuthTime
		settingsID := int64(0)
		if settings != nil {
			settingsID = settings.ID
		}
		_, err = o.sessions.BindUserSessionWithReuse(ctx, sessionIdentifier, client.ID,
			usersession.Authentication{
				UserID:          userSession.UserID,
				AdoptedAuthTime: &adoptedAt,
			}, ipAddress, &usersession.RememberedBrowserReuse{
				SettingsID:      settingsID,
				Policy:          o.rememberBrowser,
				AuthContext:     *authContext,
				PresentedSecret: presentedSecret,
				RequestedMaxAge: requestedMaxAge,
			})
		switch {
		case errors.Is(err, signinmethods.ErrUnusablePolicy):
			return SilentAuthenticationResult{
				Refusal: &ClientError{Client: client, Code: "server_error", Description: "Internal server error"},
			}, nil
		case errors.Is(err, usersession.ErrRememberedBrowserUserDisabled):
			o.auditLogger.Log(ctx, audit.EventUserDisabled, map[string]interface{}{
				"user_id": authContext.UserID,
			})
			return SilentAuthenticationResult{
				Refusal: &ClientError{Client: client, Code: "access_denied", Description: "The user account is disabled"},
			}, nil
		case errors.Is(err, usersession.ErrRememberedBrowserSessionInvalid),
			errors.Is(err, usersession.ErrStaleAuthentication),
			errors.Is(err, signinmethods.ErrLevel2EvidenceStale):
			return SilentAuthenticationResult{
				Refusal: &ClientError{Client: client, Code: oidc.ErrorLoginRequired, Description: "User authentication is required"},
			}, nil
		case errors.Is(err, usersession.ErrRememberedBrowserReuseDeclined):
			return SilentAuthenticationResult{
				Refusal: &ClientError{Client: client, Code: oidc.ErrorInteractionRequired, Description: "Higher authentication level required"},
			}, nil
		case err != nil:
			return SilentAuthenticationResult{}, err
		}
	} else {
		_, err = o.sessions.BumpUserSession(ctx, sessionIdentifier, client.ID, "", "", ipAddress)
		if errors.Is(err, usersession.ErrSessionGone) {
			return SilentAuthenticationResult{
				Refusal: &ClientError{Client: client, Code: oidc.ErrorLoginRequired, Description: "User authentication is required"},
			}, nil
		}
		if err != nil {
			return SilentAuthenticationResult{}, err
		}
	}
	o.auditLogger.Log(ctx, audit.EventBumpedUserSession, map[string]interface{}{
		"user_id":   authContext.UserID,
		"client_id": client.ID,
	})

	authContext.AuthState = ceremony.AuthStateReadyToIssueCode
	return SilentAuthenticationResult{SaveErr: browser.AddAuthContext(authContext)}, nil
}
