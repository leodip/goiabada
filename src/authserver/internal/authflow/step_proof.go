package authflow

import (
	"context"
	"database/sql"
	"log/slog"
	"time"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/ceremony"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/signinmethods"
	"github.com/leodip/goiabada/core/errs"
)

func readStepClient(ctx context.Context, database clientReader, ac *ceremony.AuthContext) (*record.Client, error) {
	req := ac.Request()
	// Direct Hub internal account ceremonies have no referring client (ClientID == ""); every step
	// treats a nil client as deployment-default policy and default brand (#1275).
	if req.IsInternalAccount() && req.ClientID == "" {
		return nil, nil
	}
	client, err := database.GetClientByClientIdentifier(ctx, nil, req.ClientID)
	if err != nil {
		return nil, err
	}
	if client == nil {
		return nil, errs.New("client not found")
	}
	return client, nil
}

// stepTargetACRLevel returns the ceremony's target ACR level without dereferencing a nil client
// on direct Hub internal account ceremonies (#1275).
func stepTargetACRLevel(ac *ceremony.AuthContext, client *record.Client) record.ACRLevel {
	fallback := record.ACRLevel2Optional
	if client != nil {
		fallback = client.DefaultACRLevel
	}
	return ac.GetTargetACRLevel(fallback)
}

// sessionForCompletion uses the same projection for max_age and auth_time.
// A fresh accepted step-up has its own known instant even when the bound
// session also contains an older proof that this client excludes.
func sessionForCompletion(registry *signinmethods.Registry, policy signinmethods.LevelPolicy, session *record.UserSession, ac *ceremony.AuthContext) *record.UserSession {
	grant := ceremony.SessionForGrant(registry, policy, session)
	if grant == nil || ac.FreshLevel2Method == "" || ac.AuthenticatedAt == nil ||
		!registry.AcceptsProofAtLevelWithPolicy(policy, signinmethods.Level2, ac.FreshLevel2Method) {
		return grant
	}
	fresh := *grant
	fresh.AuthTime = *ac.AuthenticatedAt
	return &fresh
}

// nowUTC returns now() in UTC when supplied, or time.Now().UTC() otherwise.
func nowUTC(now func() time.Time) time.Time {
	if now != nil {
		return now().UTC()
	}
	return time.Now().UTC()
}

// stepProofDatabase is what checkStepProof reads: the browser's user session when the ceremony
// relies on one, the ceremony's user, and the client's provenance when the account is disabled.
// data.Database satisfies it.
type stepProofDatabase interface {
	clientReader
	GetUserSessionBySessionIdentifier(ctx context.Context, tx *sql.Tx, sessionIdentifier string) (*record.UserSession, error)
	GetUserByID(ctx context.Context, tx *sql.Tx, userID int64) (*record.User, error)
}

// stepProofBrowser is what checkStepProof writes when a sign-in's proof no longer stands or its
// account is disabled: saving the restarted ceremony towards /auth/level1, or clearing the ceremony
// before answering access_denied.
type stepProofBrowser interface {
	stepTransitionBrowser
	ceremonyClearer
}

// stepProofPhase distinguishes steps before /auth/completed has recorded the sign-in in a user
// session from steps after it (#945 decision 1).
type stepProofPhase int

const (
	// stepProofBeforeSession covers the steps between level 1 and /auth/completed: only a
	// session-backed sign-in (!Level1AuthCompleted) relies on a session, and its validity is
	// checked with the request's max_age, as /auth/completed checks it.
	stepProofBeforeSession stepProofPhase = iota
	// stepProofAfterSession covers the steps after /auth/completed (legal acceptance and consent):
	// every sign-in relies on a session, and its validity is checked without max_age, as
	// /auth/issue checks it.
	stepProofAfterSession
)

// stepProofResult is what checkStepProof and checkBoundStepProof decided. Exactly one of User,
// Restart and ClientError is set when they return a nil error.
type stepProofResult struct {
	// User is the ceremony's user when the proof stands, returned so the step does not load the
	// user a second time.
	User *record.User

	// UserSession is the browser's current user session when the step checked one
	// (stepProofAfterSession, or !authContext.Level1AuthCompleted before completion) and the proof
	// stands, returned so /auth/level1completed does not load the session a second time. Nil when
	// no session was checked.
	UserSession *record.UserSession

	// Reuse the client read for a session-backed max_age check at the same step.
	client *record.Client

	// Policy is the request's active usable deployment sign-in method policy, resolved once from
	// settings and registry so the caller reuses the exact same snapshot without re-parsing (#1110
	// decision 1).
	Policy signinmethods.LevelPolicy

	// Restart is true when the proof no longer stands (session gone, foreign or expired, the
	// user's authentication generation moved on, a fresh level-1 sign-in before completion passed
	// the 30-minute cap, or a fresh proof method is no longer accepted under the active policy).
	// The ceremony was restarted (AuthContext.Restart) and saved towards /auth/level1; SaveErr is
	// that save's failure.
	Restart bool
	SaveErr error

	// ClientError is set when the account is disabled (access_denied, userDisabledDescription).
	// EventUserDisabled was audited and the ceremony was cleared; ClearErr is that clear's failure.
	ClientError *ClientError
	ClearErr    error
}

// checkStepProof checks whether a sign-in's level 1 proof still stands under the active deployment
// policy before a step between level 1 and /auth/completed acts on it (#945 decisions 1 to 3 and
// 5, #1110 decision 1).
func checkStepProof(
	ctx context.Context,
	database stepProofDatabase,
	sessions sessionValidity,
	auditLogger auditLogger,
	browser stepProofBrowser,
	settings *record.Settings,
	authContext *ceremony.AuthContext,
	sessionIdentifier string,
	now time.Time,
	registry *signinmethods.Registry,
) (stepProofResult, error) {
	return evaluateStepProof(ctx, database, sessions, auditLogger, browser, settings, authContext,
		sessionIdentifier, stepProofBeforeSession, now, registry)
}

// checkBoundStepProof checks whether a sign-in's proof still stands under the active deployment
// policy before a step after /auth/completed (legal acceptance or consent) acts on it (#945
// decisions 1 to 3, #1110 decision 1). Every sign-in relies on a valid owned session here, checked
// without max_age as /auth/issue checks it, and the 30-minute level-1 proof cap no longer applies
// (#945 decision 5, #1109 decision 5).
func checkBoundStepProof(
	ctx context.Context,
	database stepProofDatabase,
	sessions sessionValidity,
	auditLogger auditLogger,
	browser stepProofBrowser,
	settings *record.Settings,
	authContext *ceremony.AuthContext,
	sessionIdentifier string,
	registry *signinmethods.Registry,
) (stepProofResult, error) {
	return evaluateStepProof(ctx, database, sessions, auditLogger, browser, settings, authContext,
		sessionIdentifier, stepProofAfterSession, time.Now().UTC(), registry)
}

// evaluateStepProof is the one shared rule for every step between level 1 and /auth/issue
// (#945 decisions 1 to 5, #1110 decisions 1 and 2).
//
// Asked in order:
//  0. Active deployment policy: resolves settings against registry once; if either level has no
//     usable primary method, returns signinmethods.ErrUnusablePolicy without touching session or
//     user state (#1110 decision 2).
//  1. Session (when phase == stepProofAfterSession, or !authContext.Level1AuthCompleted before
//     completion): the browser holds a session that exists, belongs to the ceremony's user, and is
//     valid under settings (with the request's max_age before completion, as /auth/completed
//     checks it; without max_age after completion, as /auth/issue checks it). Otherwise logs a
//     warning naming the reason and the user by id only, discards the attempt with
//     AuthContext.Restart, saves the ceremony towards /auth/level1, and returns Restart: true.
//  2. User exists: loads the ceremony's user; a failed read or a missing user is returned as an
//     error (500).
//  3. Account enabled: a disabled user audits EventUserDisabled, reads the client's provenance,
//     clears the ceremony, and returns access_denied ("The user account is disabled.").
//  4. Generation: if the user's authentication generation no longer matches authContext's, logs a
//     warning naming the reason and the user by id only, restarts from the password, saves the
//     ceremony towards /auth/level1, and returns Restart: true.
//  5. Level-1 proof cap (when phase == stepProofBeforeSession): a sign-in that verified level 1
//     itself (Level1AuthCompleted) starts over once its Level1VerifiedAt is missing, zero, or more
//     than 30 minutes old at now (ceremony.Level1ProofExpired, #945 decision 5, #1109 decision 5).
//  6. Fresh proof policy: any level-1 or level-2 method verified freshly in this ceremony must
//     remain accepted under the active usable policy and usable by user, else the ceremony
//     restarts at level 1 without that credit (#1110 decision 1).
//  7. Otherwise the proof stands and User, UserSession (when checked), and Policy are returned for
//     the step to use.
func evaluateStepProof(
	ctx context.Context,
	database stepProofDatabase,
	sessions sessionValidity,
	auditLogger auditLogger,
	browser stepProofBrowser,
	settings *record.Settings,
	authContext *ceremony.AuthContext,
	sessionIdentifier string,
	phase stepProofPhase,
	now time.Time,
	registry *signinmethods.Registry,
) (stepProofResult, error) {
	if registry == nil {
		registry = signinmethods.Default()
	}
	policy, policyErr := registry.ResolveUsablePolicy(ctx, settings)
	if policyErr != nil {
		return stepProofResult{}, policyErr
	}

	proof := stepProofResult{Policy: policy.Usable}
	if phase == stepProofAfterSession || !authContext.Level1AuthCompleted {
		var maxAge *int64
		if phase == stepProofBeforeSession {
			maxAge = authContext.RequestedMaxAge()
		}
		var reason string
		var err error
		proof.UserSession, reason, err = proof.checkStepSession(ctx, database, sessions, settings, authContext, sessionIdentifier, maxAge, registry)
		if err != nil {
			return stepProofResult{}, err
		}
		if reason != "" {
			return restartStepProof(ctx, browser, authContext, reason), nil
		}
	}

	user, err := database.GetUserByID(ctx, nil, authContext.UserID)
	if err != nil {
		return stepProofResult{}, err
	}
	if user == nil {
		return stepProofResult{}, errs.New("user not found")
	}

	if !user.Enabled {
		auditLogger.Log(ctx, audit.EventUserDisabled, map[string]interface{}{
			"user_id": user.ID,
		})
		req := authContext.Request()
		var client *record.Client
		if !(req.IsInternalAccount() && req.ClientID == "") {
			client = clientProvenance(ctx, database, req.ClientID)
		}
		return stepProofResult{
			ClientError: &ClientError{
				Client:      client,
				Code:        "access_denied",
				Description: userDisabledDescription,
			},
			ClearErr: browser.ClearAuthContext(req.CeremonyID),
		}, nil
	}

	if user.AuthStateGeneration != authContext.AuthStateGeneration {
		return restartStepProof(ctx, browser, authContext, "generation_moved"), nil
	}

	if phase == stepProofBeforeSession && authContext.Level1ProofExpired(now) {
		return restartStepProof(ctx, browser, authContext, "password_expired"), nil
	}

	if !checkFreshProofAllowed(registry, policy.Usable, authContext, user) {
		return restartStepProof(ctx, browser, authContext, "method_disallowed"), nil
	}

	proof.User = user
	return proof, nil
}

func (p *stepProofResult) stepClient(ctx context.Context, database clientReader, ac *ceremony.AuthContext) (*record.Client, error) {
	if p.client != nil {
		return p.client, nil
	}
	return readStepClient(ctx, database, ac)
}

// applyClient narrows the step's policy before selecting a method or accepting a submission.
func (p *stepProofResult) applyClient(registry *signinmethods.Registry, client *record.Client, ac *ceremony.AuthContext) bool {
	p.Policy = p.Policy.ForClient(client)
	return checkFreshProofAllowed(registry, p.Policy, ac, p.User)
}

// checkFreshProofAllowed reports whether every method proved freshly during authContext remains
// accepted under policy and usable by user (#1110 decision 1).
func checkFreshProofAllowed(registry *signinmethods.Registry, policy signinmethods.LevelPolicy,
	authContext *ceremony.AuthContext, user *record.User) bool {
	if authContext == nil {
		return true
	}
	if authContext.AdoptedSessionAuthTime != nil && !registry.FreshLevel1ProofAllowed(policy, "", authContext.AuthMethods, user) {
		return false
	}
	return checkFreshProofAllowedFields(registry, policy, authContext.Level1AuthCompleted,
		authContext.FreshLevel1Method, authContext.FreshLevel2Method, authContext.AuthMethods, user)
}

func checkFreshProofAllowedFields(registry *signinmethods.Registry, policy signinmethods.LevelPolicy,
	level1AuthCompleted bool, freshLevel1Method string, freshLevel2Method string, authMethods string,
	user *record.User) bool {
	if registry == nil {
		registry = signinmethods.Default()
	}
	if level1AuthCompleted {
		if !registry.FreshLevel1ProofAllowed(policy, freshLevel1Method, authMethods, user) {
			return false
		}
	}
	for _, method := range registry.FreshLevel2Methods(freshLevel1Method, freshLevel2Method, level1AuthCompleted, authMethods) {
		if !registry.AcceptsProofForUser(policy, signinmethods.Level2, method, user) {
			return false
		}
	}
	return true
}

// checkStepSession checks that the browser's current session exists, belongs to the ceremony's
// user, and is valid under settings and requestedMaxAge (nil after completion). It returns
// (userSession, "", nil) when the session stands, or (nil, reason, nil) with the restart reason
// ("session_gone", "session_foreign", "session_expired").
func (p *stepProofResult) checkStepSession(
	ctx context.Context,
	database stepProofDatabase,
	sessions sessionValidity,
	settings *record.Settings,
	authContext *ceremony.AuthContext,
	sessionIdentifier string,
	requestedMaxAge *int64,
	registry *signinmethods.Registry,
) (*record.UserSession, string, error) {
	if sessionIdentifier == "" {
		return nil, "session_gone", nil
	}
	userSession, err := database.GetUserSessionBySessionIdentifier(ctx, nil, sessionIdentifier)
	if err != nil {
		return nil, "", err
	}
	if userSession == nil {
		return nil, "session_gone", nil
	}
	if !authContext.OwnsSession(userSession) {
		return nil, "session_foreign", nil
	}
	idleTimeout, maxLifetime := settings.UserSessionLifetimes(userSession)
	validitySession := userSession
	if requestedMaxAge != nil && authContext.AdoptedSessionAuthTime != nil {
		p.client, err = readStepClient(ctx, database, authContext)
		if err != nil {
			return nil, "", err
		}
		validitySession = sessionForCompletion(registry, p.Policy.ForClient(p.client), userSession, authContext)
	}
	if !sessions.HasValidUserSession(validitySession, idleTimeout, maxLifetime, requestedMaxAge) {
		return nil, "session_expired", nil
	}
	return userSession, "", nil
}

// restartStepProof logs the warning naming the reason and the user by id only, discards the
// attempt with AuthContext.Restart, and saves the ceremony towards /auth/level1.
func restartStepProof(ctx context.Context, browser stepTransitionBrowser, authContext *ceremony.AuthContext, reason string) stepProofResult {
	slog.WarnContext(ctx, "the sign-in proof no longer stands, restarting level 1",
		"reason", reason,
		"user_id", authContext.UserID)
	transition := captureRememberedBrowserTransition(authContext)
	authContext.Restart()
	return stepProofResult{
		Restart: true,
		SaveErr: saveStepTransition(browser, transition, authContext),
	}
}
