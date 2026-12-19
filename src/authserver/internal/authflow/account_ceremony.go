package authflow

import (
	"context"
	"database/sql"
	"slices"

	"github.com/leodip/goiabada/authserver/internal/authproof"
	"github.com/leodip/goiabada/authserver/internal/ceremony"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/urlmatch"
	"github.com/leodip/goiabada/core/errs"
)

// accountCeremonyDatabase is the narrow database port AccountCeremony needs to inspect a
// browser's current user session before choosing whether to adopt it or start at level 1.
type accountCeremonyDatabase interface {
	GetUserSessionBySessionIdentifier(ctx context.Context, tx *sql.Tx, sessionIdentifier string) (*record.UserSession, error)
	UserSessionLoadUser(ctx context.Context, tx *sql.Tx, userSession *record.UserSession) error
}

// accountCeremonyBrowser is what AccountCeremony writes to the browser session: adding the new
// internal step-up ceremony under its freshly minted ceremony ID.
type accountCeremonyBrowser interface {
	AddAuthContext(authContext *ceremony.AuthContext) error
}

// AccountCeremonyInput holds the plain parameters for starting an internal authserver account
// step-up or direct Hub sign-in ceremony (#1275).
type AccountCeremonyInput struct {
	// ClientID is the referring client's identifier for client-launched cards, or "" for direct Hub.
	ClientID string
	// ExpectedSubject is the id_token_hint's sub for client-launched cards, or "" for direct Hub.
	ExpectedSubject string
	// AccountReturnPath is the validated local /account... path on authserver to return to after
	// completion (typically carrying ?signed_in_again=1 and any ?flow=...).
	AccountReturnPath string
	// AccountFlowID is non-empty for Delete Account flows so Completion mints a flow-scoped
	// single-use 5-minute confirmation proof.
	AccountFlowID string
	// RequireFreshAuth forces a fresh level-1 sign-in even when a live session exists (e.g.
	// Delete Account or stale auth_time).
	RequireFreshAuth bool
	// Freshness is the session-freshness verdict from authproof.EvaluateRecentAuthentication.
	// When Freshness.Recent is false, the ceremony starts at requires_level_1 rather than adopting
	// a stale session.
	Freshness authproof.RecentAuthResult
	// MinACRLevel is the minimum ACR floor requested; floored to ACRLevel2Optional.
	MinACRLevel record.ACRLevel
	UILocales   []string
	UserAgent   string
	IPAddress   string
	SafeMode    bool
}

// AccountCeremonyResult is what AccountCeremony.Start produced.
type AccountCeremonyResult struct {
	AuthContext *ceremony.AuthContext
	NextStep    string
}

// AccountCeremony starts an internal authserver account step-up or direct Hub sign-in ceremony
// without going through /auth/authorize or issuing OAuth tokens (#1275).
type AccountCeremony struct {
	database accountCeremonyDatabase
	sessions sessionValidity
}

// NewAccountCeremony builds the AccountCeremony starter operation.
func NewAccountCeremony(database accountCeremonyDatabase, sessions sessionValidity) *AccountCeremony {
	return &AccountCeremony{
		database: database,
		sessions: sessions,
	}
}

// Start creates and saves an internal account ceremony:
//   - computes TargetACRLevel = max(liveSession.ACRLevel, input.MinACRLevel, ACRLevel2Optional) so
//     a stronger session (such as level2_mandatory) never drops;
//   - sets RememberBrowserMaxDays = 0 so remembered-browser offers and skips are disabled;
//   - starts at requires_level_1 (RequireFreshAuth = true) when there is no live owned session,
//     when ExpectedSubject does not match, when the user is disabled, for Delete Account
//     (AccountFlowID != ""), or when Freshness.Recent is false (stale auth_time);
//   - adopts the live owned session (level1_existing_session -> /auth/level1completed) only when
//     Freshness.Recent holds and the remaining gap is RememberedBrowser or Strong.
func (o *AccountCeremony) Start(
	ctx context.Context,
	browser accountCeremonyBrowser,
	settings *record.Settings,
	sessionIdentifier string,
	input AccountCeremonyInput,
) (AccountCeremonyResult, error) {
	if settings == nil {
		return AccountCeremonyResult{}, errs.New("settings are required to start an account ceremony")
	}
	if !urlmatch.IsLocalAccountPath(input.AccountReturnPath) {
		return AccountCeremonyResult{}, errs.Errorf("invalid internal account return path %q", input.AccountReturnPath)
	}

	var liveOwned *record.UserSession
	if sessionIdentifier != "" {
		userSession, err := o.database.GetUserSessionBySessionIdentifier(ctx, nil, sessionIdentifier)
		if err != nil {
			return AccountCeremonyResult{}, err
		}
		if userSession != nil {
			if err := o.database.UserSessionLoadUser(ctx, nil, userSession); err != nil {
				return AccountCeremonyResult{}, err
			}
			idleTimeout, maxLifetime := settings.UserSessionLifetimes(userSession)
			if o.sessions.HasValidUserSession(userSession, idleTimeout, maxLifetime, nil) &&
				userSession.User.Enabled &&
				(input.ExpectedSubject == "" || userSession.User.Subject == input.ExpectedSubject) {
				liveOwned = userSession
			}
		}
	}

	targetACR := input.MinACRLevel
	if targetACR.Priority() < record.ACRLevel2Optional.Priority() {
		targetACR = record.ACRLevel2Optional
	}
	if liveOwned != nil && liveOwned.ACRLevel.Priority() > targetACR.Priority() {
		targetACR = liveOwned.ACRLevel
	}

	mustFreshLevel1 := input.RequireFreshAuth ||
		input.AccountFlowID != "" ||
		liveOwned == nil ||
		!input.Freshness.Recent

	req := ceremony.Request{
		CeremonyID:             ceremony.NewID(),
		ClientID:               input.ClientID,
		IDTokenHintSub:         input.ExpectedSubject,
		TargetACRLevel:         string(targetACR),
		RememberBrowserMaxDays: 0,
		UILocales:              slices.Clone(input.UILocales),
		UserAgent:              input.UserAgent,
		IPAddress:              input.IPAddress,
		SafeMode:               input.SafeMode,
		AccountReturnPath:      input.AccountReturnPath,
		RequireFreshAuth:       mustFreshLevel1,
		AccountFlowID:          input.AccountFlowID,
	}

	ac := ceremony.NewAuthContext(req)
	nextStep := "/auth/level1"
	if mustFreshLevel1 {
		ac.AuthState = ceremony.AuthStateRequiresLevel1
	} else {
		adoptedAt := liveOwned.AuthTime.UTC()
		ac.AuthState = ceremony.AuthStateLevel1ExistingSession
		ac.UserID = liveOwned.UserID
		ac.AuthMethods = liveOwned.AuthMethods
		ac.AuthStateGeneration = liveOwned.AuthStateGeneration
		ac.AdoptedSessionAuthTime = &adoptedAt
		ac.Level1AuthCompleted = false
		nextStep = "/auth/level1completed"
	}

	if err := browser.AddAuthContext(ac); err != nil {
		return AccountCeremonyResult{}, err
	}
	return AccountCeremonyResult{
		AuthContext: ac,
		NextStep:    nextStep,
	}, nil
}
