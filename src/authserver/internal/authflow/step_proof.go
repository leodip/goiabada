package authflow

import (
	"context"
	"database/sql"
	"log/slog"
	"time"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/ceremony"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/errs"
)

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

	// Restart is true when the proof no longer stands (session gone, foreign or expired, the
	// user's authentication generation moved on, or a fresh level-1 sign-in before completion
	// passed the 30-minute cap). The ceremony was restarted (AuthContext.Restart) and saved towards
	// /auth/level1; SaveErr is that save's failure.
	Restart bool
	SaveErr error

	// ClientError is set when the account is disabled (access_denied, userDisabledDescription).
	// EventUserDisabled was audited and the ceremony was cleared; ClearErr is that clear's failure.
	ClientError *ClientError
	ClearErr    error
}

// checkStepProof checks whether a sign-in's level 1 proof still stands before a step between
// level 1 and /auth/completed acts on it (#945 decisions 1 to 3 and 5).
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
) (stepProofResult, error) {
	return evaluateStepProof(ctx, database, sessions, auditLogger, browser, settings, authContext,
		sessionIdentifier, stepProofBeforeSession, now)
}

// checkBoundStepProof checks whether a sign-in's proof still stands before a step after
// /auth/completed (legal acceptance or consent) acts on it (#945 decisions 1 to 3). Every sign-in
// relies on a valid owned session here, checked without max_age as /auth/issue checks it, and the
// 30-minute level-1 proof cap no longer applies (#945 decision 5, #1109 decision 5).
func checkBoundStepProof(
	ctx context.Context,
	database stepProofDatabase,
	sessions sessionValidity,
	auditLogger auditLogger,
	browser stepProofBrowser,
	settings *record.Settings,
	authContext *ceremony.AuthContext,
	sessionIdentifier string,
) (stepProofResult, error) {
	return evaluateStepProof(ctx, database, sessions, auditLogger, browser, settings, authContext,
		sessionIdentifier, stepProofAfterSession, time.Now().UTC())
}

// evaluateStepProof is the one shared rule for every step between level 1 and /auth/issue
// (#945 decisions 1 to 5).
//
// Asked in /auth/issue's order:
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
//  6. Otherwise the proof stands and User (and UserSession, when checked) are returned for the
//     step to use.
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
) (stepProofResult, error) {
	var userSession *record.UserSession
	if phase == stepProofAfterSession || !authContext.Level1AuthCompleted {
		var maxAge *int64
		if phase == stepProofBeforeSession {
			maxAge = authContext.RequestedMaxAge()
		}
		var reason string
		var err error
		userSession, reason, err = checkStepSession(ctx, database, sessions, settings, authContext, sessionIdentifier, maxAge)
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
		client := clientProvenance(ctx, database, req.ClientID)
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

	return stepProofResult{User: user, UserSession: userSession}, nil
}

// checkStepSession checks that the browser's current session exists, belongs to the ceremony's
// user, and is valid under settings and requestedMaxAge (nil after completion). It returns
// (userSession, "", nil) when the session stands, or (nil, reason, nil) with the restart reason
// ("session_gone", "session_foreign", "session_expired").
func checkStepSession(
	ctx context.Context,
	database stepProofDatabase,
	sessions sessionValidity,
	settings *record.Settings,
	authContext *ceremony.AuthContext,
	sessionIdentifier string,
	requestedMaxAge *int64,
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
	if !sessions.HasValidUserSession(userSession, idleTimeout, maxLifetime, requestedMaxAge) {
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
