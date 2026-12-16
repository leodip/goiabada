package handlers

import (
	"context"

	"github.com/leodip/goiabada/authserver/internal/issuance"
	"github.com/leodip/goiabada/authserver/internal/protocolvalidation"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/rememberedbrowser"
	"github.com/leodip/goiabada/authserver/internal/usersession"
)

// The interfaces in this file are taken by no handler. Each is the whole of a service the route
// table hands straight to the authflow operations, whose own ports name only the part each
// operation calls, and is declared here so that mockery generates one double of it in
// handlers/mocks. The handler tests build every operation from those doubles, so one expectation
// set on, say, UserSessionManager is what /auth/authorize, /auth/level1completed, /auth/completed
// and /auth/issue all meet. A method added to an authflow port that the concrete service has is
// added here too, or the doubles cannot satisfy that port. OTPSecretGenerator's double also stands
// in for apihandlers' port of the same name, structurally.

// OTPSecretGenerator mints a TOTP enrolment key and its otpauth URL. *otp.KeyGenerator satisfies it.
type OTPSecretGenerator interface {
	GenerateKeyURL(accountLabel string, appName string) (string, error)
}

// ImplicitTokenIssuer issues the implicit grant's tokens, signed in a transaction that takes the
// session row first (#197). *issuance.TokenIssuer satisfies it.
type ImplicitTokenIssuer interface {
	IssueImplicitTx(ctx context.Context, settings *record.Settings, input *issuance.ImplicitGrantInput, issueAccessToken bool, issueIDToken bool) (*issuance.ImplicitGrantResponse, error)
}

// AuthorizeValidator validates an authorization request. *protocolvalidation.AuthorizeValidator
// satisfies it.
type AuthorizeValidator interface {
	ValidateScopes(ctx context.Context, scope string) error
	ValidateClientAndRedirectURI(ctx context.Context, input *protocolvalidation.ValidateClientAndRedirectURIInput) error
	ValidateRequest(input *protocolvalidation.ValidateRequestInput) error
	ValidatePrompt(prompt string) (string, error)
	ValidateUnsupportedRequestParameters(input *protocolvalidation.ValidateUnsupportedRequestParametersInput) error
}

// CodeIssuer issues an authorization code in a transaction of its own, which takes the session row
// before the insert (#139). *issuance.CodeIssuer satisfies it.
type CodeIssuer interface {
	IssueAuthCodeTx(ctx context.Context, input *issuance.CreateCodeInput) (*record.Code, error)
}

// UserSessionManager validates, starts, binds and bumps user sessions.
// *usersession.Manager satisfies it.
type UserSessionManager interface {
	// HasValidUserSession answers whether a session is within its idle timeout, its maximum lifetime
	// and the request's max_age.
	HasValidUserSession(userSession *record.UserSession, idleTimeoutInSeconds int, maxLifetimeInSeconds int, requestedMaxAgeInSeconds *int64) bool
	// StartNewUserSession creates the create arm's session in one transaction and answers it with
	// the rows it removed. It writes nothing to the browser: the caller binds the session to the
	// browser session after it returns, and abandons it when that fails.
	StartNewUserSession(ctx context.Context, clientID int64, authentication usersession.Authentication,
		authStateGeneration int64, otpConfigGeneration *int64, device usersession.Device, ipAddress string,
		replacing *record.UserSession, settings *record.Settings) (*record.UserSession, []usersession.Removal, error)
	// StartNewUserSessionWithOptIn composes StartNewUserSession with a locked remembered-browser
	// opt-in inside the same database transaction (#1169 decisions 5, 7 and 10, #1172 decision 5).
	StartNewUserSessionWithOptIn(ctx context.Context, clientID int64, authentication usersession.Authentication,
		authStateGeneration int64, otpConfigGeneration *int64, device usersession.Device, ipAddress string,
		replacing *record.UserSession, settings *record.Settings,
		optIn *usersession.RememberedBrowserOptIn) (*record.UserSession, []usersession.Removal, rememberedbrowser.OptInResult, error)
	// StartNewUserSessionWithSkip composes StartNewUserSession with a locked remembered-browser
	// new skip inside the same database transaction (#1169 decisions 6, 7 and 10, #1172 decision 5).
	StartNewUserSessionWithSkip(ctx context.Context, clientID int64, authentication usersession.Authentication,
		authStateGeneration int64, otpConfigGeneration *int64, device usersession.Device, ipAddress string,
		replacing *record.UserSession, settings *record.Settings,
		skip *usersession.RememberedBrowserSkip) (*record.UserSession, []usersession.Removal, rememberedbrowser.NewSkipResult, error)
	// AbandonUserSession deletes a session StartNewUserSession committed when binding it to the
	// browser session failed, and returns cause, joined with the delete's failure if it failed.
	AbandonUserSession(ctx context.Context, userSession *record.UserSession, cause error) error
	// BumpUserSession updates an existing session's last accessed time and client list, and raises
	// its ACR and adds its methods, never lowering either (#537). A non-empty ipAddress replaces the
	// session's recorded address; empty leaves it.
	BumpUserSession(ctx context.Context, sessionIdentifier string, clientID int64,
		authMethods string, acrLevel record.ACRLevel, ipAddress string) (*record.UserSession, error)
	// BindUserSession is BumpUserSession for a completed sign-in: under the owning user lock (when
	// replacing or stepping up with a real second factor) and the session's row lock, it checks the
	// sign-in's one-time code claim on the user, replaces any remembered_browser skip marker on
	// genuine step-up or writes the sign-in's authentication over the session with replace, clears
	// any obsolete remembered_browser_management_id, sets auth_time, and promotes
	// otp_config_generation on the same transaction when otpConfigGeneration is non-nil (#542, #1172
	// decision 7).
	BindUserSession(ctx context.Context, sessionIdentifier string, clientID int64,
		authentication usersession.Authentication, replace bool, otpConfigGeneration *int64, ipAddress string) (*record.UserSession, error)
	// BindUserSessionWithOptIn composes BindUserSession with a locked remembered-browser opt-in
	// inside the same database transaction (#1169 decisions 5, 7 and 10, #1172 decision 5).
	BindUserSessionWithOptIn(ctx context.Context, sessionIdentifier string, clientID int64,
		authentication usersession.Authentication, replace bool, otpConfigGeneration *int64, ipAddress string,
		optIn *usersession.RememberedBrowserOptIn) (*record.UserSession, rememberedbrowser.OptInResult, error)
	// BindUserSessionWithSkip composes BindUserSession with a locked remembered-browser new skip
	// inside the same database transaction (#1169 decisions 6, 7 and 10, #1172 decision 5).
	BindUserSessionWithSkip(ctx context.Context, sessionIdentifier string, clientID int64,
		authentication usersession.Authentication, replace bool, otpConfigGeneration *int64, ipAddress string,
		skip *usersession.RememberedBrowserSkip) (*record.UserSession, rememberedbrowser.NewSkipResult, error)
	// BindUserSessionWithReuse bumps a remembered-browser marked optional session only after
	// verifying PurposeReuse and ConfirmSkipReuseTx under decision 5's lock order (#1169 decisions
	// 3, 6, 7 and 10, #1172 decision 6).
	BindUserSessionWithReuse(ctx context.Context, sessionIdentifier string, clientID int64,
		authentication usersession.Authentication, ipAddress string,
		reuse *usersession.RememberedBrowserReuse) (*record.UserSession, error)
	// AuthenticationIsStale answers, without locking or writing, whether BindUserSession would
	// refuse authentication as older than the session's (#538), so the reuse arm can refuse before
	// it rotates the browser session's identifier rather than after.
	AuthenticationIsStale(ctx context.Context, sessionIdentifier string,
		authentication usersession.Authentication) (bool, error)
}

// PermissionChecker narrows a scope to what a user holds. *permissions.Checker satisfies
// it.
type PermissionChecker interface {
	FilterOutScopesWhereUserIsNotAuthorized(ctx context.Context, scope string, user *record.User) (string, error)
}
