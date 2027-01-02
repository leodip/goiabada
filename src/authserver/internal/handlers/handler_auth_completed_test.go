package handlers

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"github.com/leodip/goiabada/core/errs"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/ceremony"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/authserver/internal/signinmethods"
	"github.com/leodip/goiabada/authserver/internal/usersession"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	handlersmocks "github.com/leodip/goiabada/authserver/internal/handlers/mocks"
	"github.com/leodip/goiabada/core/requestid"
)

func TestHandleAuthCompletedGet(t *testing.T) {
	t.Run("Successful flow, existing session (SSO reuse), consent not required", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		userSessionManager := handlersmocks.NewUserSessionManager(t)
		database := datamocks.NewDatabase(t)
		templateFS := fstest.MapFS{}
		auditLogger := handlersmocks.NewAuditLogger(t)
		permissionChecker := handlersmocks.NewPermissionChecker(t)

		handler := buildAuthCompletedGet(authCompletedGetDeps{
			pageRenderer:       pageRenderer,
			ceremonyStore:      ceremonyStore,
			userSessionManager: userSessionManager,
			database:           database,
			templateFS:         templateFS,
			auditLogger:        auditLogger,
			permissionChecker:  permissionChecker,
		})

		req, _ := http.NewRequest("GET", "/auth/completed?ceremony="+testCeremonyID, nil)
		// The reuse bump records the browser's address, read as the rest of the server reads
		// it, so the session holds the latest address it was seen from (#243).
		req.RemoteAddr = "203.0.113.7:4444"
		req = withSessionSettings(req)
		rr := httptest.NewRecorder()

		// SSO reuse: AuthenticatedAt is nil (not set by password handler)
		authContext := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID: testCeremonyID,
			ClientID:   "test-client",
		})
		authContext.AuthState = ceremony.AuthStateAuthenticationCompleted
		authContext.UserID = 1
		authContext.Scope = "openid profile"

		sessionIdentifier := "test-session"
		ctx := reqctx.WithSessionIdentifier(req.Context(), sessionIdentifier)
		req = req.WithContext(ctx)

		ceremonyStore.On("GetAuthContext", mock.MatchedBy(func(r *http.Request) bool {
			id, ok := reqctx.SessionIdentifierFrom(r.Context())
			return ok && id == sessionIdentifier
		})).Return(authContext, nil)

		sessionAuthTime := time.Now().UTC().Add(-5 * time.Minute)
		userSession := &record.UserSession{
			ID:       1,
			UserID:   1,
			ACRLevel: record.ACRLevel1,
			AuthTime: sessionAuthTime,
		}
		database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, sessionIdentifier).Return(userSession, nil)
		database.On("UserSessionLoadUser", mock.Anything, mock.Anything, userSession).Return(nil)

		client := &record.Client{
			ID:                       1,
			ClientIdentifier:         "test-client",
			ConsentRequired:          false,
			DefaultACRLevel:          record.ACRLevel1,
			AuthorizationCodeEnabled: true,
		}
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(client, nil)

		userSessionManager.On("HasValidUserSession", userSession, testIdleTimeoutInSeconds, testMaxLifetimeInSeconds, mock.AnythingOfType("*int64")).Return(true)
		userSessionManager.On("BindUserSession", mock.Anything, sessionIdentifier, int64(1),
			boundWith("", record.ACRLevel1), mock.Anything, (*int64)(nil), "203.0.113.7").Return(userSession, nil)

		// SSO reuse: no UpdateUserSession call (AuthTime is NOT refreshed)

		auditLogger.On("Log", mock.Anything, audit.EventBumpedUserSession, mock.Anything).Return()

		user := &record.User{
			ID:      1,
			Enabled: true,
		}
		database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(user, nil)

		permissionChecker.On("FilterOutScopesWhereUserIsNotAuthorized", mock.Anything, "openid profile", user).Return("openid profile", nil)

		ceremonyStore.On("SaveAuthContext", rr, req, mock.MatchedBy(func(ac *ceremony.AuthContext) bool {
			return ac.AuthState == ceremony.AuthStateReadyToIssueCode &&
				ac.AuthenticatedAt != nil && ac.AuthenticatedAt.Equal(sessionAuthTime)
		})).Return(nil)

		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusFound, rr.Code)
		assert.Equal(t, testBaseURL+"/auth/issue?ceremony="+testCeremonyID, rr.Header().Get("Location"))

		// Ordinary single sign-on raises nothing: the ceremony recorded no methods and the
		// target ACR is the one the session already holds. Rotating here would replace the
		// identifier on every page a signed-in user visits, and two concurrent requests
		// from one browser would each strand the other's cookie (#266 decision 6).
		ceremonyStore.AssertNotCalled(t, "RegenerateSession", mock.Anything, mock.Anything, mock.Anything, mock.Anything)

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		userSessionManager.AssertExpectations(t)
		database.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
		permissionChecker.AssertExpectations(t)
	})

	// =====================================================================================
	// A ceremony binds only to a session belonging to the user it authenticated (#133).
	//
	// The three subtests below are one condition seen from its three sides: a foreign session
	// that is still valid, a foreign session that is not, and a same-user session that is not.
	// The first two must be terminated and replaced, the third must be replaced and NOT
	// terminated, and it is the third that stops termination from widening into "any session
	// the create arm found", which would revoke a user's own offline grants on an ordinary
	// expired-session login.
	//
	// Every one of them gives the ambient session a HIGHER ACR than the target, which is what
	// makes the acr assertion mean something: with the ambient session fed to SetACRLevel the
	// context would leave carrying level2_mandatory, and with the bound session it leaves
	// carrying level1, the only level anyone proved in this ceremony.
	// =====================================================================================

	// crossUserTerminateTx is an opaque non-nil transaction. Letting BeginTransaction return nil
	// would exercise a shape production never runs.
	crossUserTerminateTx := &sql.Tx{}

	// stubCrossUserTermination registers the six calls revocation.TerminateUserSessionTx and
	// revocation.RevokeRefreshTokens make for one session. Thin on purpose: revocation_test.go owns the
	// exhaustive termination table, and restating it here would mean two places to update.
	// RollbackTransaction is included because the deferred rollback runs on the success path too,
	// where it is a no-op against a committed transaction; a test omitting it fails on the strict
	// mock.
	//
	// record, when non-nil, is called with "commit" at the moment CommitTransaction returns, so a
	// subtest can pin the audit events against the transaction boundary they are documented to
	// follow. Nothing else observes ordering: the strict mock records that a call happened, not
	// when.
	stubCrossUserTermination := func(database *datamocks.Database, userSession *record.UserSession,
		revokedCodeCount int64, tokens []*record.RefreshToken, recordEdge func(string)) {

		datamocks.ExpectRunInTransaction(database, crossUserTerminateTx, func(edge string) {
			if recordEdge != nil && edge == "commit" {
				recordEdge("commit")
			}
		})
		expectForeignSessionApps(database, crossUserTerminateTx, userSession)
		database.On("RevokeCodesBySessionIdentifier", mock.Anything, crossUserTerminateTx, userSession.SessionIdentifier).
			Return(revokedCodeCount, nil).Once()
		database.On("GetRefreshTokensBySessionIdentifier", mock.Anything, crossUserTerminateTx, userSession.SessionIdentifier).
			Return(tokens, nil).Once()
		for i := range tokens {
			jti := tokens[i].RefreshTokenJTI
			database.On("UpdateRefreshToken", mock.Anything, crossUserTerminateTx, mock.MatchedBy(func(rt *record.RefreshToken) bool {
				return rt.RefreshTokenJTI == jti
			})).Return(nil).Once()
		}
		database.On("DeleteUserSession", mock.Anything, crossUserTerminateTx, userSession.ID).Return(nil).Once()
	}

	t.Run("Valid session belonging to another user is terminated and replaced", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		userSessionManager := handlersmocks.NewUserSessionManager(t)
		database := datamocks.NewDatabase(t)
		templateFS := fstest.MapFS{}
		auditLogger := handlersmocks.NewAuditLogger(t)
		permissionChecker := handlersmocks.NewPermissionChecker(t)

		handler := buildAuthCompletedGet(authCompletedGetDeps{
			pageRenderer:       pageRenderer,
			ceremonyStore:      ceremonyStore,
			userSessionManager: userSessionManager,
			database:           database,
			templateFS:         templateFS,
			auditLogger:        auditLogger,
			permissionChecker:  permissionChecker,
		})

		req, _ := http.NewRequest("GET", "/auth/completed?ceremony="+testCeremonyID, nil)
		req = withSessionSettings(req)
		rr := httptest.NewRecorder()

		// User 2 authenticated in this ceremony, on a browser still cookied to user 1's
		// session: prompt=login and an id_token_hint naming someone else both arrive here
		// in exactly this shape.
		pwdAuthTime := time.Now().UTC()
		authContext := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID: testCeremonyID,
			ClientID:   "test-client",
		})
		authContext.AuthState = ceremony.AuthStateAuthenticationCompleted
		authContext.UserID = 2
		authContext.Scope = "openid profile"
		authContext.AuthMethods = "pwd"
		authContext.AuthStateGeneration = 3
		authContext.AuthenticatedAt = &pwdAuthTime
		authContext.Level1VerifiedAt = &pwdAuthTime
		authContext.Level1AuthCompleted = true

		sessionIdentifier := "session-of-user-1"
		ctx := reqctx.WithSessionIdentifier(req.Context(), sessionIdentifier)
		// The request id chi's middleware would have put there, read back by the
		// EventTerminatedUserSession expectation below (#328 seam 3).
		ctx = requestid.NewContext(ctx, "goiabada/req-completed-1")
		req = req.WithContext(ctx)

		ceremonyStore.On("GetAuthContext", mock.MatchedBy(func(r *http.Request) bool {
			id, ok := reqctx.SessionIdentifierFrom(r.Context())
			return ok && id == sessionIdentifier
		})).Return(authContext, nil)

		foreignSession := &record.UserSession{
			ID:                7,
			UserID:            1,
			SessionIdentifier: sessionIdentifier,
			ACRLevel:          record.ACRLevel2Mandatory,
			AuthMethods:       "pwd otp",
			AuthTime:          time.Now().UTC().Add(-10 * time.Minute),
		}
		database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, sessionIdentifier).Return(foreignSession, nil)
		database.On("UserSessionLoadUser", mock.Anything, mock.Anything, foreignSession).Return(nil)

		client := &record.Client{
			ID:                       1,
			ClientIdentifier:         "test-client",
			ConsentRequired:          false,
			DefaultACRLevel:          record.ACRLevel1,
			AuthorizationCodeEnabled: true,
		}
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(client, nil)

		// True, so ownership is the only thing keeping this ceremony off the reuse arm. No
		// BumpUserSession expectation is registered anywhere in this subtest, and the mock is
		// strict, so reusing the other user's session fails the case.
		userSessionManager.On("HasValidUserSession", foreignSession, testIdleTimeoutInSeconds, testMaxLifetimeInSeconds, mock.AnythingOfType("*int64")).Return(true)

		// The order in which the handover is written down, which the strict mock does not
		// observe on its own: every audit event has to follow the commit, or an event attests
		// to a termination that could still have rolled back.
		var sequence []string

		stubCrossUserTermination(database, foreignSession, 2, []*record.RefreshToken{
			{ID: 11, RefreshTokenJTI: "rt-of-user-1"},
		}, func(step string) { sequence = append(sequence, step) })

		recordEvent := func(args mock.Arguments) { sequence = append(sequence, args.Get(1).(string)) }

		var replacedPayload map[string]interface{}
		auditLogger.On("Log", mock.Anything, audit.EventCrossUserSessionReplaced, mock.Anything).
			Run(func(args mock.Arguments) {
				recordEvent(args)
				replacedPayload = args.Get(2).(map[string]interface{})
			}).Return().Once()
		var deletedPayload map[string]interface{}
		auditLogger.On("Log", mock.Anything, audit.EventDeletedUserSession, mock.Anything).
			Run(func(args mock.Arguments) {
				recordEvent(args)
				deletedPayload = args.Get(2).(map[string]interface{})
			}).Return().Once()
		var terminatedPayload map[string]interface{}
		// revocation.LogTerminatedUserSession is one of the three revocation helpers that took neither an
		// *http.Request nor a context before #328, so this is the call shape the compiler could
		// not have forced on its own: the helper has to be handed the request's context by each
		// of its eight callers, and the id below is how this case says it was.
		auditLogger.On("Log", mock.MatchedBy(func(ctx context.Context) bool {
			return requestid.FromContext(ctx) == "goiabada/req-completed-1"
		}), audit.EventTerminatedUserSession, mock.Anything).
			Run(func(args mock.Arguments) {
				recordEvent(args)
				terminatedPayload = args.Get(2).(map[string]interface{})
			}).Return().Once()
		auditLogger.On("Log", mock.Anything, audit.EventStartedNewUserSession, mock.Anything).
			Run(recordEvent).Return().Once()

		newAuthTime := time.Now().UTC()
		newSession := &record.UserSession{
			ID:                8,
			SessionIdentifier: "new-session-of-user-2",
			UserID:            2,
			ACRLevel:          record.ACRLevel1,
			AuthTime:          newAuthTime,
		}
		var minted string
		userSessionManager.On("StartNewUserSession", theContextOf(req), int64(1),
			signedInAs(int64(2), "pwd", record.ACRLevel1, &pwdAuthTime), int64(3), (*int64)(nil), aNewDeviceOf(req, &minted), "", (*record.UserSession)(nil), testSessionSettings).
			Run(func(mock.Arguments) { sequence = append(sequence, "session-created") }).
			Return(newSession, nil, nil)
		expectNewSessionBound(ceremonyStore, rr, req, 2, "new-session-of-user-2")

		user := &record.User{ID: 2, Enabled: true, AuthStateGeneration: 3}
		database.On("GetUserByID", mock.Anything, mock.Anything, int64(2)).Return(user, nil)
		database.On("GetUserPermissionScopes", mock.Anything, mock.Anything, int64(2)).Return(nil, nil).Once()

		permissionChecker.On("FilterOutScopesWhereUserIsNotAuthorized", mock.Anything, "openid profile", user).Return("openid profile", nil)

		// level1, the target, rather than the maximum taken with the other user's
		// level2_mandatory. This is the assertion the higher ambient ACR above exists for.
		ceremonyStore.On("SaveAuthContext", rr, req, mock.MatchedBy(func(ac *ceremony.AuthContext) bool {
			return ac.AuthState == ceremony.AuthStateReadyToIssueCode &&
				ac.ACRLevel == record.ACRLevel1 &&
				ac.AuthenticatedAt != nil && ac.AuthenticatedAt.Equal(newAuthTime)
		})).Return(nil)

		expectCeremonyConfirmed(ceremonyStore, rr, req)

		handler.ServeHTTP(rr, req)

		assert.Equal(t, minted, deviceCookieOf(t, rr).Value, "the device cookie holds the identifier the session was recorded with")

		assert.Equal(t, http.StatusFound, rr.Code)
		assert.Equal(t, testBaseURL+"/auth/issue?ceremony="+testCeremonyID, rr.Header().Get("Location"))

		// The event exists to name both parties: without previousUserId an operator cannot tell
		// a browser changing hands from an administrator ending a session.
		assert.Equal(t, int64(2), replacedPayload["user_id"])
		assert.Equal(t, int64(1), replacedPayload["previous_user_id"])
		assert.Equal(t, sessionIdentifier, replacedPayload["previous_session_identifier"])
		assert.Equal(t, int64(1), replacedPayload["client_id"])

		// The terminated event reports the session that was ended, and its logged_in_user is
		// deliberately empty: the cookie still named user 1 at that instant, so recording it
		// would name the party being terminated as the actor.
		assert.Equal(t, int64(1), terminatedPayload["user_id"])
		assert.Equal(t, int64(7), terminatedPayload["user_session_id"])
		assert.Equal(t, sessionIdentifier, terminatedPayload["session_identifier"])
		assert.Contains(t, terminatedPayload, "logged_in_user")
		assert.Empty(t, terminatedPayload["logged_in_user"])
		assert.Equal(t, int64(2), terminatedPayload["revoked_code_count"])
		assert.Equal(t, []string{"rt-of-user-1"}, terminatedPayload["revoked_refresh_token_jtis"])

		// deleted_user_session beside it, the lifecycle record every other caller of
		// revocation.TerminateUserSessionTx writes. Without it a handover is the one termination a consumer
		// watching that stream never sees. Its loggedInUser is empty for the same reason.
		assert.Equal(t, int64(7), deletedPayload["user_session_id"])
		// The session's user, the one handed over from, not the user signing in (#780 decision 5).
		assert.Equal(t, int64(1), deletedPayload["user_id"])
		assert.Contains(t, deletedPayload, "logged_in_user")
		assert.Empty(t, deletedPayload["logged_in_user"])
		// And why it went, which is what tells this deletion from a sign-in's own sweep in the
		// lifecycle stream without correlating it with the event above (#564 decision 7).
		assert.Equal(t, "replaced_by_other_user", deletedPayload["reason"])
		assert.Len(t, deletedPayload, 4)

		// No audit event before the commit, and the reason before the replacement. An event
		// written before the transaction commits would attest to a termination that could still
		// roll back; started_new_user_session is the only event that says a replacement exists,
		// so it has to follow the session that was actually created.
		assert.Equal(t, []string{
			"commit",
			audit.EventCrossUserSessionReplaced,
			audit.EventDeletedUserSession,
			audit.EventTerminatedUserSession,
			"session-created",
			audit.EventStartedNewUserSession,
		}, sequence)

		// The other user's row is not written to, only deleted. A bump would leave it alive
		// carrying this ceremony's auth methods.
		assertNotAttempted(t, database, "UpdateUserSession")

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		userSessionManager.AssertExpectations(t)
		database.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
		permissionChecker.AssertExpectations(t)
	})

	// The entry path #133 did not name. middleware.SessionIdentifier
	// publishes the ambient identifier whenever the row exists, applying no idle, max lifetime
	// or max_age test, so a session that has stopped being valid still reaches this handler with
	// its cookie intact. Termination must not be nested under validity: a row nobody can resume
	// still has offline refresh tokens that work, and the browser it belongs to has changed
	// hands either way.
	t.Run("Session belonging to another user is terminated even when it is no longer valid", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		userSessionManager := handlersmocks.NewUserSessionManager(t)
		database := datamocks.NewDatabase(t)
		templateFS := fstest.MapFS{}
		auditLogger := handlersmocks.NewAuditLogger(t)
		permissionChecker := handlersmocks.NewPermissionChecker(t)

		handler := buildAuthCompletedGet(authCompletedGetDeps{
			pageRenderer:       pageRenderer,
			ceremonyStore:      ceremonyStore,
			userSessionManager: userSessionManager,
			database:           database,
			templateFS:         templateFS,
			auditLogger:        auditLogger,
			permissionChecker:  permissionChecker,
		})

		req, _ := http.NewRequest("GET", "/auth/completed?ceremony="+testCeremonyID, nil)
		req = withSessionSettings(req)
		rr := httptest.NewRecorder()

		pwdAuthTime := time.Now().UTC()
		authContext := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID: testCeremonyID,
			ClientID:   "test-client",
		})
		authContext.AuthState = ceremony.AuthStateAuthenticationCompleted
		authContext.UserID = 2
		authContext.Scope = "openid profile"
		authContext.AuthMethods = "pwd"
		authContext.AuthStateGeneration = 3
		authContext.AuthenticatedAt = &pwdAuthTime
		authContext.Level1VerifiedAt = &pwdAuthTime
		authContext.Level1AuthCompleted = true

		sessionIdentifier := "expired-session-of-user-1"
		ctx := reqctx.WithSessionIdentifier(req.Context(), sessionIdentifier)
		req = req.WithContext(ctx)

		ceremonyStore.On("GetAuthContext", mock.MatchedBy(func(r *http.Request) bool {
			id, ok := reqctx.SessionIdentifierFrom(r.Context())
			return ok && id == sessionIdentifier
		})).Return(authContext, nil)

		foreignSession := &record.UserSession{
			ID:                7,
			UserID:            1,
			SessionIdentifier: sessionIdentifier,
			ACRLevel:          record.ACRLevel2Mandatory,
			AuthMethods:       "pwd otp",
			AuthTime:          time.Now().UTC().Add(-10 * time.Minute),
		}
		database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, sessionIdentifier).Return(foreignSession, nil)
		database.On("UserSessionLoadUser", mock.Anything, mock.Anything, foreignSession).Return(nil)

		client := &record.Client{
			ID:                       1,
			ClientIdentifier:         "test-client",
			ConsentRequired:          false,
			DefaultACRLevel:          record.ACRLevel1,
			AuthorizationCodeEnabled: true,
		}
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(client, nil)

		// Both false this time, which is the whole point of the row.
		userSessionManager.On("HasValidUserSession", foreignSession, testIdleTimeoutInSeconds, testMaxLifetimeInSeconds, mock.AnythingOfType("*int64")).Return(false)

		// No refresh tokens, so the sweep finds nothing and the event still attests that the
		// action happened.
		stubCrossUserTermination(database, foreignSession, 0, nil, nil)

		auditLogger.On("Log", mock.Anything, audit.EventCrossUserSessionReplaced, mock.Anything).Return().Once()
		auditLogger.On("Log", mock.Anything, audit.EventDeletedUserSession, mock.Anything).Return().Once()
		auditLogger.On("Log", mock.Anything, audit.EventTerminatedUserSession, mock.Anything).Return().Once()
		auditLogger.On("Log", mock.Anything, audit.EventStartedNewUserSession, mock.Anything).Return().Once()

		newAuthTime := time.Now().UTC()
		newSession := &record.UserSession{
			ID:                8,
			SessionIdentifier: "new-session-of-user-2",
			UserID:            2,
			ACRLevel:          record.ACRLevel1,
			AuthTime:          newAuthTime,
		}
		var minted string
		userSessionManager.On("StartNewUserSession", theContextOf(req), int64(1),
			signedInAs(int64(2), "pwd", record.ACRLevel1, &pwdAuthTime), int64(3), (*int64)(nil), aNewDeviceOf(req, &minted), "", (*record.UserSession)(nil), testSessionSettings).Return(newSession, nil, nil)
		expectNewSessionBound(ceremonyStore, rr, req, 2, "new-session-of-user-2")

		user := &record.User{ID: 2, Enabled: true, AuthStateGeneration: 3}
		database.On("GetUserByID", mock.Anything, mock.Anything, int64(2)).Return(user, nil)
		database.On("GetUserPermissionScopes", mock.Anything, mock.Anything, int64(2)).Return(nil, nil).Once()

		permissionChecker.On("FilterOutScopesWhereUserIsNotAuthorized", mock.Anything, "openid profile", user).Return("openid profile", nil)

		ceremonyStore.On("SaveAuthContext", rr, req, mock.MatchedBy(func(ac *ceremony.AuthContext) bool {
			return ac.AuthState == ceremony.AuthStateReadyToIssueCode &&
				ac.ACRLevel == record.ACRLevel1 &&
				ac.AuthenticatedAt != nil && ac.AuthenticatedAt.Equal(newAuthTime)
		})).Return(nil)

		expectCeremonyConfirmed(ceremonyStore, rr, req)

		handler.ServeHTTP(rr, req)

		assert.Equal(t, minted, deviceCookieOf(t, rr).Value, "the device cookie holds the identifier the session was recorded with")

		assert.Equal(t, http.StatusFound, rr.Code)
		assert.Equal(t, testBaseURL+"/auth/issue?ceremony="+testCeremonyID, rr.Header().Get("Location"))

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		userSessionManager.AssertExpectations(t)
		database.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
		permissionChecker.AssertExpectations(t)
	})

	// The control that bounds the termination above. An ordinary sign-in on a session that has
	// idled out arrives here with a non-nil ambient session too, and that one belongs to the
	// person signing in. Terminating it would revoke their own offline refresh tokens and any
	// authorization code they had not yet redeemed, on nothing more than an expired session.
	t.Run("Own session that is no longer valid is replaced but not terminated", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		userSessionManager := handlersmocks.NewUserSessionManager(t)
		database := datamocks.NewDatabase(t)
		templateFS := fstest.MapFS{}
		auditLogger := handlersmocks.NewAuditLogger(t)
		permissionChecker := handlersmocks.NewPermissionChecker(t)

		handler := buildAuthCompletedGet(authCompletedGetDeps{
			pageRenderer:       pageRenderer,
			ceremonyStore:      ceremonyStore,
			userSessionManager: userSessionManager,
			database:           database,
			templateFS:         templateFS,
			auditLogger:        auditLogger,
			permissionChecker:  permissionChecker,
		})

		req, _ := http.NewRequest("GET", "/auth/completed?ceremony="+testCeremonyID, nil)
		req.RemoteAddr = "203.0.113.7:4444"
		req = withSessionSettings(req)
		rr := httptest.NewRecorder()

		pwdAuthTime := time.Now().UTC()
		authContext := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID: testCeremonyID,
			ClientID:   "test-client",
		})
		authContext.AuthState = ceremony.AuthStateAuthenticationCompleted
		authContext.UserID = 1
		authContext.Scope = "openid profile"
		authContext.AuthMethods = "pwd"
		authContext.AuthStateGeneration = 3
		authContext.AuthenticatedAt = &pwdAuthTime
		authContext.Level1VerifiedAt = &pwdAuthTime
		authContext.Level1AuthCompleted = true

		sessionIdentifier := "expired-session-of-user-1"
		ctx := reqctx.WithSessionIdentifier(req.Context(), sessionIdentifier)
		req = req.WithContext(ctx)

		ceremonyStore.On("GetAuthContext", mock.MatchedBy(func(r *http.Request) bool {
			id, ok := reqctx.SessionIdentifierFrom(r.Context())
			return ok && id == sessionIdentifier
		})).Return(authContext, nil)

		ownSession := &record.UserSession{
			ID:                7,
			UserID:            1,
			SessionIdentifier: sessionIdentifier,
			ACRLevel:          record.ACRLevel2Mandatory,
			AuthMethods:       "pwd otp",
			AuthTime:          time.Now().UTC().Add(-10 * time.Minute),
		}
		database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, sessionIdentifier).Return(ownSession, nil)
		database.On("UserSessionLoadUser", mock.Anything, mock.Anything, ownSession).Return(nil)

		client := &record.Client{
			ID:                       1,
			ClientIdentifier:         "test-client",
			ConsentRequired:          false,
			DefaultACRLevel:          record.ACRLevel1,
			AuthorizationCodeEnabled: true,
		}
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(client, nil)

		userSessionManager.On("HasValidUserSession", ownSession, testIdleTimeoutInSeconds, testMaxLifetimeInSeconds, mock.AnythingOfType("*int64")).Return(false)

		// No termination expectations at all. The mock is strict, so any of the six calls
		// revocation.TerminateUserSessionTx makes fails this case, and no cross_user_session_replaced or
		// terminated_user_session event is permitted either. The expired row is still ended: it is
		// handed to StartNewUserSession as the session this sign-in replaces, which deletes it with
		// nothing revoked, and its one deleted_user_session event is written here (#243).
		var sequence []string
		recordEvent := func(args mock.Arguments) { sequence = append(sequence, args.Get(1).(string)) }
		auditLogger.On("Log", mock.Anything, audit.EventDeletedUserSession, map[string]interface{}{
			"user_session_id": int64(7),
			"user_id":         int64(1),
			"logged_in_user":  "",
			"reason":          "replaced_by_sign_in",
		}).Run(recordEvent).Return().Once()
		auditLogger.On("Log", mock.Anything, audit.EventStartedNewUserSession, mock.Anything).Run(recordEvent).Return().Once()

		newAuthTime := time.Now().UTC()
		newSession := &record.UserSession{
			ID:                8,
			SessionIdentifier: "new-session-of-user-1",
			UserID:            1,
			ACRLevel:          record.ACRLevel1,
			AuthTime:          newAuthTime,
		}
		var minted string
		userSessionManager.On("StartNewUserSession", theContextOf(req), int64(1),
			signedInAs(int64(1), "pwd", record.ACRLevel1, &pwdAuthTime), int64(3), (*int64)(nil), aNewDeviceOf(req, &minted), "203.0.113.7", ownSession, testSessionSettings).
			Return(newSession, []usersession.Removal{{Session: *ownSession, Reason: "replaced_by_sign_in"}}, nil)
		expectNewSessionBound(ceremonyStore, rr, req, 1, "new-session-of-user-1")

		user := &record.User{ID: 1, Enabled: true, AuthStateGeneration: 3}
		database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(user, nil)
		database.On("GetUserPermissionScopes", mock.Anything, mock.Anything, int64(1)).Return(nil, nil).Once()

		permissionChecker.On("FilterOutScopesWhereUserIsNotAuthorized", mock.Anything, "openid profile", user).Return("openid profile", nil)

		// The same-user half of decision 3: the expired row's level2_mandatory does not raise
		// the acr of a token bound to the level1 session this ceremony just created.
		ceremonyStore.On("SaveAuthContext", rr, req, mock.MatchedBy(func(ac *ceremony.AuthContext) bool {
			return ac.AuthState == ceremony.AuthStateReadyToIssueCode &&
				ac.ACRLevel == record.ACRLevel1 &&
				ac.AuthenticatedAt != nil && ac.AuthenticatedAt.Equal(newAuthTime)
		})).Return(nil)

		expectCeremonyConfirmed(ceremonyStore, rr, req)

		handler.ServeHTTP(rr, req)

		assert.Equal(t, minted, deviceCookieOf(t, rr).Value, "the device cookie holds the identifier the session was recorded with")

		assert.Equal(t, http.StatusFound, rr.Code)
		assert.Equal(t, testBaseURL+"/auth/issue?ceremony="+testCeremonyID, rr.Header().Get("Location"))

		assertNotAttempted(t, database, "RunInTransaction", "RevokeCodesBySessionIdentifier",
			"GetRefreshTokensBySessionIdentifier", "DeleteUserSession")
		assert.Equal(t, []string{audit.EventDeletedUserSession, audit.EventStartedNewUserSession}, sequence,
			"the replaced row's event is written once, after the commit StartNewUserSession reported")

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		userSessionManager.AssertExpectations(t)
		database.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
		permissionChecker.AssertExpectations(t)
	})

	// The rotation binding the new session fails after the start's transaction committed, so the rows
	// the start removed are gone, and the new row is abandoned. Each removal is audited before the
	// 500, because an event is owed for every deletion that happened, and no started_new_user_session
	// is written, because the new row was abandoned; nor is the device cookie. When the start reports
	// no removals, nothing is audited at all. (#243, #198)
	for _, tc := range []struct {
		name    string
		removed []usersession.Removal
		events  []string
	}{
		{
			name: "a replacement failure after the commit audits the rows it removed and answers 500",
			removed: []usersession.Removal{
				{Session: record.UserSession{ID: 7, UserID: 1}, Reason: "replaced_by_sign_in"},
				// Another user's session on the same device: the event names its own user, not the
				// one signing in (#780 decision 5).
				{Session: record.UserSession{ID: 9, UserID: 5}, Reason: "same_device"},
			},
			events: []string{audit.EventDeletedUserSession, audit.EventDeletedUserSession},
		},
		{
			name:    "a replacement failure that removed nothing audits nothing and answers 500",
			removed: nil,
			events:  nil,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pageRenderer := handlersmocks.NewPageRenderer(t)
			ceremonyStore := handlersmocks.NewCeremonyStore(t)
			userSessionManager := handlersmocks.NewUserSessionManager(t)
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			permissionChecker := handlersmocks.NewPermissionChecker(t)

			handler := buildAuthCompletedGet(authCompletedGetDeps{
				pageRenderer:       pageRenderer,
				ceremonyStore:      ceremonyStore,
				userSessionManager: userSessionManager,
				database:           database,
				templateFS:         fstest.MapFS{},
				auditLogger:        auditLogger,
				permissionChecker:  permissionChecker,
			})

			req, _ := http.NewRequest("GET", "/auth/completed?ceremony="+testCeremonyID, nil)
			req.RemoteAddr = "203.0.113.7:4444"
			req = withSessionSettings(req)
			rr := httptest.NewRecorder()

			pwdAuthTime := time.Now().UTC()
			authContext := ceremony.NewAuthContext(ceremony.Request{
				CeremonyID: testCeremonyID,
				ClientID:   "test-client",
			})
			authContext.AuthState = ceremony.AuthStateAuthenticationCompleted
			authContext.UserID = 1
			authContext.Scope = "openid profile"
			authContext.AuthMethods = "pwd"
			authContext.AuthStateGeneration = 3
			authContext.AuthenticatedAt = &pwdAuthTime
			authContext.Level1VerifiedAt = &pwdAuthTime
			authContext.Level1AuthCompleted = true

			sessionIdentifier := "expired-session-of-user-1"
			req = req.WithContext(reqctx.WithSessionIdentifier(req.Context(), sessionIdentifier))
			ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)

			ownSession := &record.UserSession{ID: 7, UserID: 1, SessionIdentifier: sessionIdentifier}
			database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, sessionIdentifier).Return(ownSession, nil)
			database.On("UserSessionLoadUser", mock.Anything, mock.Anything, ownSession).Return(nil)
			database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(&record.Client{
				ID: 1, ClientIdentifier: "test-client", DefaultACRLevel: record.ACRLevel1, AuthorizationCodeEnabled: true,
			}, nil)
			userSessionManager.On("HasValidUserSession", ownSession, testIdleTimeoutInSeconds, testMaxLifetimeInSeconds, mock.AnythingOfType("*int64")).Return(false)
			database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).
				Return(&record.User{ID: 1, Enabled: true, AuthStateGeneration: 3}, nil)
			database.On("GetUserPermissionScopes", mock.Anything, mock.Anything, int64(1)).Return(nil, nil).Once()

			var events []string
			var auditedIDs []int64
			var auditedReasons []interface{}
			var auditedUserIDs []interface{}
			var answered bool
			auditLogger.On("Log", mock.Anything, audit.EventDeletedUserSession, mock.Anything).Run(func(args mock.Arguments) {
				assert.False(t, answered, "every removal is audited before the 500 is written")
				events = append(events, args.Get(1).(string))
				auditedIDs = append(auditedIDs, args.Get(2).(map[string]interface{})["user_session_id"].(int64))
				auditedReasons = append(auditedReasons, args.Get(2).(map[string]interface{})["reason"])
				auditedUserIDs = append(auditedUserIDs, args.Get(2).(map[string]interface{})["user_id"])
			}).Return().Maybe()

			startError := errors.New("unable to rotate the browser session identifier")
			started := &record.UserSession{ID: 10, SessionIdentifier: "new-session-of-user-1", UserID: 1}
			var minted string
			userSessionManager.On("StartNewUserSession", theContextOf(req), int64(1),
				signedInAs(int64(1), "pwd", record.ACRLevel1, &pwdAuthTime), int64(3), (*int64)(nil), aNewDeviceOf(req, &minted), "203.0.113.7", ownSession, testSessionSettings).
				Return(started, tc.removed, nil)
			rotateError := errors.New("the backend refused the write")
			ceremonyStore.On("RegenerateSessionAndBind", rr, req, testCeremonyID, int64(1), "new-session-of-user-1", ceremony.KeepSignedIn{}).
				Return(rotateError).Once()
			// The rotation's failure, wrapped, is the cause the abandonment is handed; what it answers is
			// what the 500 carries.
			userSessionManager.On("AbandonUserSession", theContextOf(req), started, mock.MatchedBy(func(cause error) bool {
				return errors.Is(cause, rotateError) &&
					strings.Contains(cause.Error(), "unable to rotate the browser session identifier")
			})).Return(startError).Once()

			pageRenderer.On("InternalServerError", rr, req, startError).Run(func(mock.Arguments) { answered = true }).Return().Once()
			expectCeremonyConfirmed(ceremonyStore, rr, req)

			handler.ServeHTTP(rr, req)

			assert.True(t, answered)
			assert.Equal(t, tc.events, events)
			wantIDs := []int64(nil)
			wantReasons := []interface{}(nil)
			for _, removal := range tc.removed {
				wantIDs = append(wantIDs, removal.Session.ID)
				wantReasons = append(wantReasons, removal.Reason)
			}
			assert.Equal(t, wantIDs, auditedIDs)
			assert.Equal(t, wantReasons, auditedReasons, "each event carries the reason its removal was reported with")
			if tc.removed != nil {
				assert.Equal(t, []interface{}{int64(1), int64(5)}, auditedUserIDs, "each event names its own session's user")
			} else {
				assert.Nil(t, auditedUserIDs)
			}
			auditLogger.AssertNotCalled(t, "Log", mock.Anything, audit.EventStartedNewUserSession, mock.Anything)
			ceremonyStore.AssertNotCalled(t, "SaveAuthContext", mock.Anything, mock.Anything, mock.Anything)
			noDeviceCookieIn(t, rr)
			userSessionManager.AssertExpectations(t)
		})
	}

	// The failure side of the same condition. A termination that did not commit must stop the
	// ceremony dead: the previous user's grants are still live, so minting a replacement session
	// and an authorization code on top of them would hand the browser to the new user while
	// leaving the old user's refresh tokens working. Both other callers of revocation.TerminateUserSessionTx
	// pin exactly this, in TestHandleUserSessionDelete_TerminationFailureIsA500 and
	// TestHandleAccountSessionDelete_TerminationFailureIsA500, and it is the audit suppression
	// that matters as much as the 500: an event written on a rolled-back termination is a false
	// security record.
	t.Run("Termination failure is a 500 with nothing audited and no replacement", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		userSessionManager := handlersmocks.NewUserSessionManager(t)
		database := datamocks.NewDatabase(t)
		templateFS := fstest.MapFS{}
		auditLogger := handlersmocks.NewAuditLogger(t)
		permissionChecker := handlersmocks.NewPermissionChecker(t)

		handler := buildAuthCompletedGet(authCompletedGetDeps{
			pageRenderer:       pageRenderer,
			ceremonyStore:      ceremonyStore,
			userSessionManager: userSessionManager,
			database:           database,
			templateFS:         templateFS,
			auditLogger:        auditLogger,
			permissionChecker:  permissionChecker,
		})

		req, _ := http.NewRequest("GET", "/auth/completed?ceremony="+testCeremonyID, nil)
		req = withSessionSettings(req)
		rr := httptest.NewRecorder()

		pwdAuthTime := time.Now().UTC()
		authContext := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID: testCeremonyID,
			ClientID:   "test-client",
		})
		authContext.AuthState = ceremony.AuthStateAuthenticationCompleted
		authContext.UserID = 2
		authContext.Scope = "openid profile"
		authContext.AuthMethods = "pwd"
		authContext.AuthStateGeneration = 3
		authContext.AuthenticatedAt = &pwdAuthTime
		authContext.Level1VerifiedAt = &pwdAuthTime
		authContext.Level1AuthCompleted = true

		sessionIdentifier := "session-of-user-1"
		ctx := reqctx.WithSessionIdentifier(req.Context(), sessionIdentifier)
		req = req.WithContext(ctx)

		ceremonyStore.On("GetAuthContext", mock.MatchedBy(func(r *http.Request) bool {
			id, ok := reqctx.SessionIdentifierFrom(r.Context())
			return ok && id == sessionIdentifier
		})).Return(authContext, nil)

		foreignSession := &record.UserSession{
			ID:                7,
			UserID:            1,
			SessionIdentifier: sessionIdentifier,
			ACRLevel:          record.ACRLevel2Mandatory,
			AuthMethods:       "pwd otp",
			AuthTime:          time.Now().UTC().Add(-10 * time.Minute),
		}
		database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, sessionIdentifier).Return(foreignSession, nil)
		database.On("UserSessionLoadUser", mock.Anything, mock.Anything, foreignSession).Return(nil)

		client := &record.Client{
			ID:                       1,
			ClientIdentifier:         "test-client",
			ConsentRequired:          false,
			DefaultACRLevel:          record.ACRLevel1,
			AuthorizationCodeEnabled: true,
		}
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(client, nil)

		userSessionManager.On("HasValidUserSession", foreignSession, testIdleTimeoutInSeconds, testMaxLifetimeInSeconds, mock.AnythingOfType("*int64")).Return(true)
		database.On("GetUserByID", mock.Anything, mock.Anything, int64(2)).
			Return(&record.User{ID: 2, Enabled: true, AuthStateGeneration: 3}, nil)
		database.On("GetUserPermissionScopes", mock.Anything, mock.Anything, int64(2)).Return(nil, nil).Once()

		// The deletion fails, which since #139 is the FIRST write inside the transaction: it is the
		// statement that takes the session row, and the two sweeps follow it. So the deferred
		// rollback runs and nothing was committed. Same failure point the two API callers use.
		deleteError := errors.New("the session delete failed")
		stub := datamocks.ExpectRunInTransaction(database, crossUserTerminateTx)
		expectForeignSessionApps(database, crossUserTerminateTx, foreignSession)
		database.On("DeleteUserSession", mock.Anything, crossUserTerminateTx, foreignSession.ID).
			Return(deleteError).Once()

		pageRenderer.On("InternalServerError", rr, req, mock.MatchedBy(func(err error) bool {
			return err.Error() == deleteError.Error()
		})).Return().Once()

		expectCeremonyConfirmed(ceremonyStore, rr, req)

		handler.ServeHTTP(rr, req)

		// No redirect to /auth/issue, so no code can be minted from this ceremony.
		assert.Equal(t, http.StatusOK, rr.Code)
		assert.Empty(t, rr.Header().Get("Location"))

		// Nothing committed, nothing deleted, and no replacement session. The browser is left
		// cookied to the session that is still there, which is the fail-closed direction.
		require.ErrorIs(t, stub.BodyErr, deleteError, "the body hands its error to the helper, which rolls back")
		assertNotAttempted(t, database, "RevokeCodesBySessionIdentifier",
			"GetRefreshTokensBySessionIdentifier", "UpdateRefreshToken", "UpdateUserSession")
		// Eleven mock.Anything, one per parameter. AssertNotCalled compares the whole argument
		// list, so a count that does not match the method's never matches a call either and
		// the assertion passes however often the method ran. It was seven here, one short of
		// the eight parameters the method had, so it asserted nothing until #252.
		userSessionManager.AssertNotCalled(t, "StartNewUserSession", mock.Anything, mock.Anything, mock.Anything,
			mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
		userSessionManager.AssertNotCalled(t, "BindUserSession", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
		ceremonyStore.AssertNotCalled(t, "SaveAuthContext", mock.Anything, mock.Anything, mock.Anything)

		// Not one audit event. cross_user_session_replaced or terminated_user_session written
		// here would attest to a revocation that rolled back.
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		userSessionManager.AssertExpectations(t)
		database.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
		permissionChecker.AssertExpectations(t)
	})

	// The other failure side, and the one the audit placement above rests on. Here the
	// termination has already committed and its three events are already written when
	// StartNewUserSession fails, so the handover is on the record and no replacement exists.
	// That asymmetry is deliberate: cross_user_session_replaced attests the ending and its
	// reason, started_new_user_session attests the replacement, and the absence of the second
	// after the first is how an operator sees a handover that did not complete. The ceremony
	// still has to stop dead, because it now has no session at all to bind a code to.
	t.Run("Replacement failure after a committed termination is a 500 with the handover recorded", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		userSessionManager := handlersmocks.NewUserSessionManager(t)
		database := datamocks.NewDatabase(t)
		templateFS := fstest.MapFS{}
		auditLogger := handlersmocks.NewAuditLogger(t)
		permissionChecker := handlersmocks.NewPermissionChecker(t)

		handler := buildAuthCompletedGet(authCompletedGetDeps{
			pageRenderer:       pageRenderer,
			ceremonyStore:      ceremonyStore,
			userSessionManager: userSessionManager,
			database:           database,
			templateFS:         templateFS,
			auditLogger:        auditLogger,
			permissionChecker:  permissionChecker,
		})

		req, _ := http.NewRequest("GET", "/auth/completed?ceremony="+testCeremonyID, nil)
		req = withSessionSettings(req)
		rr := httptest.NewRecorder()

		pwdAuthTime := time.Now().UTC()
		authContext := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID: testCeremonyID,
			ClientID:   "test-client",
		})
		authContext.AuthState = ceremony.AuthStateAuthenticationCompleted
		authContext.UserID = 2
		authContext.Scope = "openid profile"
		authContext.AuthMethods = "pwd"
		authContext.AuthStateGeneration = 3
		authContext.AuthenticatedAt = &pwdAuthTime
		authContext.Level1VerifiedAt = &pwdAuthTime
		authContext.Level1AuthCompleted = true

		sessionIdentifier := "session-of-user-1"
		ctx := reqctx.WithSessionIdentifier(req.Context(), sessionIdentifier)
		req = req.WithContext(ctx)

		ceremonyStore.On("GetAuthContext", mock.MatchedBy(func(r *http.Request) bool {
			id, ok := reqctx.SessionIdentifierFrom(r.Context())
			return ok && id == sessionIdentifier
		})).Return(authContext, nil)

		foreignSession := &record.UserSession{
			ID:                7,
			UserID:            1,
			SessionIdentifier: sessionIdentifier,
			ACRLevel:          record.ACRLevel2Mandatory,
			AuthMethods:       "pwd otp",
			AuthTime:          time.Now().UTC().Add(-10 * time.Minute),
		}
		database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, sessionIdentifier).Return(foreignSession, nil)
		database.On("UserSessionLoadUser", mock.Anything, mock.Anything, foreignSession).Return(nil)

		client := &record.Client{
			ID:                       1,
			ClientIdentifier:         "test-client",
			ConsentRequired:          false,
			DefaultACRLevel:          record.ACRLevel1,
			AuthorizationCodeEnabled: true,
		}
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(client, nil)

		userSessionManager.On("HasValidUserSession", foreignSession, testIdleTimeoutInSeconds, testMaxLifetimeInSeconds, mock.AnythingOfType("*int64")).Return(true)
		database.On("GetUserByID", mock.Anything, mock.Anything, int64(2)).
			Return(&record.User{ID: 2, Enabled: true, AuthStateGeneration: 3}, nil).Once()
		database.On("GetUserPermissionScopes", mock.Anything, mock.Anything, int64(2)).Return(nil, nil).Once()

		var sequence []string
		stubCrossUserTermination(database, foreignSession, 2, []*record.RefreshToken{
			{ID: 11, RefreshTokenJTI: "rt-of-user-1"},
		}, func(step string) { sequence = append(sequence, step) })

		recordEvent := func(args mock.Arguments) { sequence = append(sequence, args.Get(1).(string)) }

		// Once each: the termination committed, so all three are owed exactly one time even
		// though the ceremony is about to fail.
		auditLogger.On("Log", mock.Anything, audit.EventCrossUserSessionReplaced, mock.Anything).Run(recordEvent).Return().Once()
		auditLogger.On("Log", mock.Anything, audit.EventDeletedUserSession, mock.Anything).Run(recordEvent).Return().Once()
		auditLogger.On("Log", mock.Anything, audit.EventTerminatedUserSession, mock.Anything).Run(recordEvent).Return().Once()

		startError := errors.New("the replacement session could not be created")
		var minted string
		userSessionManager.On("StartNewUserSession", theContextOf(req), int64(1),
			signedInAs(int64(2), "pwd", record.ACRLevel1, &pwdAuthTime), int64(3), (*int64)(nil), aNewDeviceOf(req, &minted), "", (*record.UserSession)(nil), testSessionSettings).Return(nil, nil, startError)

		pageRenderer.On("InternalServerError", rr, req, mock.MatchedBy(func(err error) bool {
			return err.Error() == startError.Error()
		})).Return().Once()

		expectCeremonyConfirmed(ceremonyStore, rr, req)

		handler.ServeHTTP(rr, req)

		noDeviceCookieIn(t, rr)

		// No redirect, so nothing is issued on a ceremony left with no session.
		assert.Equal(t, http.StatusOK, rr.Code)
		assert.Empty(t, rr.Header().Get("Location"))

		// The handover is recorded and the replacement is not, which is the whole shape of this
		// outcome. started_new_user_session claims a session exists, and none does.
		assert.Equal(t, []string{
			"commit",
			audit.EventCrossUserSessionReplaced,
			audit.EventDeletedUserSession,
			audit.EventTerminatedUserSession,
		}, sequence)
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, audit.EventStartedNewUserSession, mock.Anything)

		// The ceremony stops at the failure: no ACR is saved and no scope is filtered, so nothing
		// downstream can act as though a session were bound. The user was loaded once, before the
		// binding, to decide it could go ahead (#522 decision 6).
		ceremonyStore.AssertNotCalled(t, "SaveAuthContext", mock.Anything, mock.Anything, mock.Anything)
		assertNotAttempted(t, database, "UpdateUserSession")
		userSessionManager.AssertNotCalled(t, "BindUserSession", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		userSessionManager.AssertExpectations(t)
		database.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
		permissionChecker.AssertExpectations(t)
	})

	t.Run("Successful flow, existing session with re-auth, consent not required", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		userSessionManager := handlersmocks.NewUserSessionManager(t)
		database := datamocks.NewDatabase(t)
		templateFS := fstest.MapFS{}
		auditLogger := handlersmocks.NewAuditLogger(t)
		permissionChecker := handlersmocks.NewPermissionChecker(t)

		handler := buildAuthCompletedGet(authCompletedGetDeps{
			pageRenderer:       pageRenderer,
			ceremonyStore:      ceremonyStore,
			userSessionManager: userSessionManager,
			database:           database,
			templateFS:         templateFS,
			auditLogger:        auditLogger,
			permissionChecker:  permissionChecker,
		})

		req, _ := http.NewRequest("GET", "/auth/completed?ceremony="+testCeremonyID, nil)
		req = withSessionSettings(req)
		rr := httptest.NewRecorder()

		// Re-auth case (e.g. prompt=login): AuthenticatedAt set by password handler.
		//
		// Deliberately 90 minutes old, which is the whole point of the case. The browser owns
		// the hop from /auth/pwd to here, so the credential's instant and this handler's clock
		// are two different times whenever the browser pauses, and only an old capture can tell
		// the two apart. "now" would pass against either behaviour (#252 decision 8).
		pwdAuthTime := time.Now().UTC().Add(-90 * time.Minute)
		authContext := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID: testCeremonyID,
			ClientID:   "test-client",
		})
		authContext.AuthState = ceremony.AuthStateAuthenticationCompleted
		authContext.UserID = 1
		authContext.Scope = "openid profile"
		authContext.AuthenticatedAt = &pwdAuthTime

		sessionIdentifier := "test-session"
		ctx := reqctx.WithSessionIdentifier(req.Context(), sessionIdentifier)
		req = req.WithContext(ctx)

		ceremonyStore.On("GetAuthContext", mock.MatchedBy(func(r *http.Request) bool {
			id, ok := reqctx.SessionIdentifierFrom(r.Context())
			return ok && id == sessionIdentifier
		})).Return(authContext, nil)

		// The session's previous AuthTime, older still, so "the row was written" and "the row
		// was written with the captured instant" are distinguishable.
		oldAuthTime := time.Now().UTC().Add(-4 * time.Hour)
		userSession := &record.UserSession{
			ID:       1,
			UserID:   1,
			ACRLevel: record.ACRLevel1,
			AuthTime: oldAuthTime,
		}
		database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, sessionIdentifier).Return(userSession, nil)
		database.On("UserSessionLoadUser", mock.Anything, mock.Anything, userSession).Return(nil)

		client := &record.Client{
			ID:                       1,
			ClientIdentifier:         "test-client",
			ConsentRequired:          false,
			DefaultACRLevel:          record.ACRLevel1,
			AuthorizationCodeEnabled: true,
		}
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(client, nil)

		userSessionManager.On("HasValidUserSession", userSession, testIdleTimeoutInSeconds, testMaxLifetimeInSeconds, mock.AnythingOfType("*int64")).Return(true)
		// The bind answers the row as it wrote it.
		refreshed := *userSession
		refreshed.AuthTime = pwdAuthTime

		// Re-auth: AuthTime is refreshed in the bind. The value is the captured credential
		// instant exactly, not merely something newer than what the row held: Equal here is what
		// fails if the handler reads the clock instead. The ceremony did not verify the password
		// itself, so it raises the session rather than replacing its authentication.
		userSessionManager.On("BindUserSession", mock.Anything, sessionIdentifier, int64(1),
			mock.MatchedBy(func(a usersession.Authentication) bool {
				return a.ACRLevel == record.ACRLevel1 && a.AuthTime != nil && a.AuthTime.Equal(pwdAuthTime) &&
					a.Level1AuthTime == nil
			}), false, (*int64)(nil), "").Return(&refreshed, nil)

		auditLogger.On("Log", mock.Anything, audit.EventBumpedUserSession, mock.Anything).Return()

		user := &record.User{
			ID:      1,
			Enabled: true,
		}
		database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(user, nil)

		permissionChecker.On("FilterOutScopesWhereUserIsNotAuthorized", mock.Anything, "openid profile", user).Return("openid profile", nil)

		// And the context carries that same instant onward, which is what /auth/issue stamps
		// onto the code and the token issuer then signs as auth_time.
		ceremonyStore.On("SaveAuthContext", rr, req, mock.MatchedBy(func(ac *ceremony.AuthContext) bool {
			return ac.AuthState == ceremony.AuthStateReadyToIssueCode &&
				ac.AuthenticatedAt != nil && ac.AuthenticatedAt.Equal(pwdAuthTime)
		})).Return(nil)

		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusFound, rr.Code)
		assert.Equal(t, testBaseURL+"/auth/issue?ceremony="+testCeremonyID, rr.Header().Get("Location"))

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		userSessionManager.AssertExpectations(t)
		database.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
		permissionChecker.AssertExpectations(t)
	})

	// prompt=login at a level 1 client over the user's own level 3 session. The ceremony verified
	// the password itself (Level1AuthCompleted), so it is a new authentication: the session takes its
	// level, methods and credential instant, exactly what the create arm would stamp on a new
	// session, and the token's acr is the level this authentication reached. Until #537 the session
	// kept level 3 while its methods dropped to "pwd", and the token said level 3 beside ["pwd"].
	// The replacement is the bind's, asked for with replace, in the transaction that holds the row.
	t.Run("a ceremony that verified the password replaces the reused session's authentication (#537)", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		userSessionManager := handlersmocks.NewUserSessionManager(t)
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		permissionChecker := handlersmocks.NewPermissionChecker(t)

		handler := buildAuthCompletedGet(authCompletedGetDeps{
			pageRenderer:       pageRenderer,
			ceremonyStore:      ceremonyStore,
			userSessionManager: userSessionManager,
			database:           database,
			templateFS:         fstest.MapFS{},
			auditLogger:        auditLogger,
			permissionChecker:  permissionChecker,
		})

		req, _ := http.NewRequest("GET", "/auth/completed?ceremony="+testCeremonyID, nil)
		req = withSessionSettings(req)
		rr := httptest.NewRecorder()

		pwdAuthTime := time.Now().UTC().Add(-2 * time.Minute)
		authContext := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID: testCeremonyID,
			ClientID:   "test-client",
		})
		authContext.AuthState = ceremony.AuthStateAuthenticationCompleted
		authContext.UserID = 1
		authContext.Scope = "openid"
		authContext.AuthMethods = "pwd"
		authContext.AuthenticatedAt = &pwdAuthTime
		authContext.Level1VerifiedAt = &pwdAuthTime
		authContext.Level1AuthCompleted = true
		sessionIdentifier := "test-session"
		req = req.WithContext(reqctx.WithSessionIdentifier(req.Context(), sessionIdentifier))
		ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)

		userSession := &record.UserSession{
			ID:          1,
			UserID:      1,
			ACRLevel:    record.ACRLevel2Mandatory,
			AuthMethods: "pwd otp",
			AuthTime:    time.Now().UTC().Add(-3 * time.Hour),
		}
		database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, sessionIdentifier).Return(userSession, nil)
		database.On("UserSessionLoadUser", mock.Anything, mock.Anything, userSession).Return(nil)
		client := &record.Client{ID: 1, ClientIdentifier: "test-client", DefaultACRLevel: record.ACRLevel1, AuthorizationCodeEnabled: true}
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(client, nil)

		userSessionManager.On("HasValidUserSession", userSession, testIdleTimeoutInSeconds, testMaxLifetimeInSeconds, mock.AnythingOfType("*int64")).Return(true)
		// A drop, not a raise: no identifier rotation (RegenerateSession has no expectation). The
		// bind replaces the session's authentication with this one, its password's instant
		// included, and answers the row as it wrote it (#542).
		replaced := *userSession
		replaced.ACRLevel, replaced.AuthMethods, replaced.AuthTime = record.ACRLevel1, "pwd", pwdAuthTime
		userSessionManager.On("BindUserSession", mock.Anything, sessionIdentifier, int64(1),
			mock.MatchedBy(func(a usersession.Authentication) bool {
				return a.UserID == 1 && a.ACRLevel == record.ACRLevel1 && a.AuthMethods == "pwd" &&
					a.AuthTime != nil && a.AuthTime.Equal(pwdAuthTime) &&
					a.Level1AuthTime != nil && a.Level1AuthTime.Equal(pwdAuthTime)
			}), true, (*int64)(nil), "").Return(&replaced, nil).Once()
		auditLogger.On("Log", mock.Anything, audit.EventBumpedUserSession, mock.Anything).Return()
		// The ceremony carried no Stay signed in answer, so the session is left with no
		// answer (#743).
		ceremonyStore.On("RecordKeepSignedIn", rr, req, testCeremonyID, ceremony.KeepSignedIn{}).Return(nil).Once()

		user := &record.User{ID: 1, Enabled: true}
		database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(user, nil)
		database.On("GetUserPermissionScopes", mock.Anything, mock.Anything, int64(1)).Return(nil, nil).Once()
		permissionChecker.On("FilterOutScopesWhereUserIsNotAuthorized", mock.Anything, "openid", user).Return("openid", nil)

		// The code /auth/issue mints carries these: acr level 1, amr ["pwd"], auth_time the
		// password's instant, all three about the same authentication.
		ceremonyStore.On("SaveAuthContext", rr, req, mock.MatchedBy(func(ac *ceremony.AuthContext) bool {
			return ac.AuthState == ceremony.AuthStateReadyToIssueCode &&
				ac.ACRLevel == record.ACRLevel1 && ac.AuthMethods == "pwd" &&
				ac.AuthenticatedAt != nil && ac.AuthenticatedAt.Equal(pwdAuthTime)
		})).Return(nil)

		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusFound, rr.Code)
		assert.Equal(t, testBaseURL+"/auth/issue?ceremony="+testCeremonyID, rr.Header().Get("Location"))
		ceremonyStore.AssertExpectations(t)
		userSessionManager.AssertExpectations(t)
		database.AssertExpectations(t)
	})

	// The only row that distinguishes the two spellings of userReallyAuthenticated. The SSO
	// subtest above carries nil, which short-circuits before !IsZero() is reached, and the
	// re-auth subtest carries a nonzero timestamp, which passes either way; so with the
	// !IsZero() term deleted a zero AuthenticatedAt would count as authentication and the
	// session's AuthTime would be overwritten with now. That term is pre-existing and the
	// #129 gate does not read it, but nothing else in the file covers it (found by round 2
	// of the stage 5 review).
	t.Run("Successful flow, existing session, zero AuthenticatedAt does not refresh AuthTime", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		userSessionManager := handlersmocks.NewUserSessionManager(t)
		database := datamocks.NewDatabase(t)
		templateFS := fstest.MapFS{}
		auditLogger := handlersmocks.NewAuditLogger(t)
		permissionChecker := handlersmocks.NewPermissionChecker(t)

		handler := buildAuthCompletedGet(authCompletedGetDeps{
			pageRenderer:       pageRenderer,
			ceremonyStore:      ceremonyStore,
			userSessionManager: userSessionManager,
			database:           database,
			templateFS:         templateFS,
			auditLogger:        auditLogger,
			permissionChecker:  permissionChecker,
		})

		req, _ := http.NewRequest("GET", "/auth/completed?ceremony="+testCeremonyID, nil)
		req = withSessionSettings(req)
		rr := httptest.NewRecorder()

		// Non-nil but zero, which is what an AuthContext round-tripped through the cookie
		// yields for an absent RFC 3339 timestamp.
		var zeroAuthenticatedAt time.Time
		authContext := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID: testCeremonyID,
			ClientID:   "test-client",
		})
		authContext.AuthState = ceremony.AuthStateAuthenticationCompleted
		authContext.UserID = 1
		authContext.Scope = "openid profile"
		authContext.AuthenticatedAt = &zeroAuthenticatedAt

		sessionIdentifier := "test-session"
		ctx := reqctx.WithSessionIdentifier(req.Context(), sessionIdentifier)
		req = req.WithContext(ctx)

		ceremonyStore.On("GetAuthContext", mock.MatchedBy(func(r *http.Request) bool {
			id, ok := reqctx.SessionIdentifierFrom(r.Context())
			return ok && id == sessionIdentifier
		})).Return(authContext, nil)

		sessionAuthTime := time.Now().UTC().Add(-5 * time.Minute)
		userSession := &record.UserSession{
			ID:       1,
			UserID:   1,
			ACRLevel: record.ACRLevel1,
			AuthTime: sessionAuthTime,
		}
		database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, sessionIdentifier).Return(userSession, nil)
		database.On("UserSessionLoadUser", mock.Anything, mock.Anything, userSession).Return(nil)

		client := &record.Client{
			ID:                       1,
			ClientIdentifier:         "test-client",
			ConsentRequired:          false,
			DefaultACRLevel:          record.ACRLevel1,
			AuthorizationCodeEnabled: true,
		}
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(client, nil)

		userSessionManager.On("HasValidUserSession", userSession, testIdleTimeoutInSeconds, testMaxLifetimeInSeconds, mock.AnythingOfType("*int64")).Return(true)
		userSessionManager.On("BindUserSession", mock.Anything, sessionIdentifier, int64(1),
			boundWith("", record.ACRLevel1), mock.Anything, (*int64)(nil), "").Return(userSession, nil)

		// No UpdateUserSession expectation: a zero timestamp is not authentication, so
		// AuthTime must not be refreshed. Reaching it fails the case on the strict mock.

		auditLogger.On("Log", mock.Anything, audit.EventBumpedUserSession, mock.Anything).Return()

		user := &record.User{
			ID:      1,
			Enabled: true,
		}
		database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(user, nil)

		permissionChecker.On("FilterOutScopesWhereUserIsNotAuthorized", mock.Anything, "openid profile", user).Return("openid profile", nil)

		// The session's existing AuthTime is carried forward rather than replaced.
		ceremonyStore.On("SaveAuthContext", rr, req, mock.MatchedBy(func(ac *ceremony.AuthContext) bool {
			return ac.AuthState == ceremony.AuthStateReadyToIssueCode &&
				ac.AuthenticatedAt != nil && ac.AuthenticatedAt.Equal(sessionAuthTime)
		})).Return(nil)

		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusFound, rr.Code)
		assert.Equal(t, testBaseURL+"/auth/issue?ceremony="+testCeremonyID, rr.Header().Get("Location"))

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		userSessionManager.AssertExpectations(t)
		database.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
		permissionChecker.AssertExpectations(t)
	})

	t.Run("Successful flow, new session, consent not required", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		userSessionManager := handlersmocks.NewUserSessionManager(t)
		database := datamocks.NewDatabase(t)
		templateFS := fstest.MapFS{}
		auditLogger := handlersmocks.NewAuditLogger(t)
		permissionChecker := handlersmocks.NewPermissionChecker(t)

		handler := buildAuthCompletedGet(authCompletedGetDeps{
			pageRenderer:       pageRenderer,
			ceremonyStore:      ceremonyStore,
			userSessionManager: userSessionManager,
			database:           database,
			templateFS:         templateFS,
			auditLogger:        auditLogger,
			permissionChecker:  permissionChecker,
		})

		req, _ := http.NewRequest("GET", "/auth/completed?ceremony="+testCeremonyID, nil)
		req = withSessionSettings(req)
		rr := httptest.NewRecorder()

		// This ceremony did level 1: authflow.PasswordSubmission sets both of these. Without
		// Level1AuthCompleted the #129 gate restarts level 1 rather than starting a
		// session, so this subtest is also the positive control for that gate.
		//
		// Deliberately 10 minutes old (within the 30-minute password cap), so the
		// StartNewUserSession expectation below pins that the handler forwards the captured
		// credential instant rather than reading the clock: with "now" the assertion would pass
		// against either behaviour (#252 decision 8).
		pwdAuthTime := time.Now().UTC().Add(-10 * time.Minute)
		authContext := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID: testCeremonyID,
			ClientID:   "test-client",
		})
		authContext.AuthState = ceremony.AuthStateAuthenticationCompleted
		authContext.UserID = 1
		authContext.Scope = "openid profile"
		authContext.AuthMethods = "pwd"
		// Nonzero so the StartNewUserSession expectation below pins that the handler
		// forwards THIS value. With 0 the assertion would also pass against a
		// hard-coded zero (#106 decision 11).
		authContext.AuthStateGeneration = 7
		authContext.AuthenticatedAt = &pwdAuthTime
		authContext.Level1VerifiedAt = &pwdAuthTime
		authContext.Level1AuthCompleted = true

		sessionIdentifier := "new-test-session"
		ctx := reqctx.WithSessionIdentifier(req.Context(), sessionIdentifier)
		req = req.WithContext(ctx)

		ceremonyStore.On("GetAuthContext", mock.MatchedBy(func(r *http.Request) bool {
			id, ok := reqctx.SessionIdentifierFrom(r.Context())
			return ok && id == sessionIdentifier
		})).Return(authContext, nil)

		// Simulating no existing session
		database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, sessionIdentifier).Return(nil, nil)
		database.On("UserSessionLoadUser", mock.Anything, mock.Anything, (*record.UserSession)(nil)).Return(nil)

		client := &record.Client{
			ID:                       1,
			ClientIdentifier:         "test-client",
			ConsentRequired:          false,
			DefaultACRLevel:          record.ACRLevel1,
			AuthorizationCodeEnabled: true,
		}
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(client, nil)

		// Expect HasValidUserSession to return false for a new session
		userSessionManager.On("HasValidUserSession", (*record.UserSession)(nil), testIdleTimeoutInSeconds, testMaxLifetimeInSeconds, mock.AnythingOfType("*int64")).Return(false)

		// Expect StartNewUserSession to be called instead of BumpUserSession
		sessionAuthTime := time.Now().UTC()
		newUserSession := &record.UserSession{
			ID:                1,
			SessionIdentifier: "new-session-of-user-1",
			UserID:            1,
			ACRLevel:          record.ACRLevel1,
			AuthTime:          sessionAuthTime,
		}
		var minted string
		userSessionManager.On("StartNewUserSession", theContextOf(req), int64(1), signedInAs(int64(1), "pwd", record.ACRLevel1, &pwdAuthTime), int64(7), (*int64)(nil), aNewDeviceOf(req, &minted), "", (*record.UserSession)(nil), testSessionSettings).Return(newUserSession, nil, nil)
		expectNewSessionBound(ceremonyStore, rr, req, 1, "new-session-of-user-1")

		auditLogger.On("Log", mock.Anything, audit.EventStartedNewUserSession, mock.Anything).Return()

		user := &record.User{
			ID:                  1,
			Enabled:             true,
			AuthStateGeneration: 7,
		}
		database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(user, nil)
		database.On("GetUserPermissionScopes", mock.Anything, mock.Anything, int64(1)).Return(nil, nil).Once()

		permissionChecker.On("FilterOutScopesWhereUserIsNotAuthorized", mock.Anything, "openid profile", user).Return("openid profile", nil)

		ceremonyStore.On("SaveAuthContext", rr, req, mock.MatchedBy(func(ac *ceremony.AuthContext) bool {
			return ac.AuthState == ceremony.AuthStateReadyToIssueCode &&
				ac.AuthenticatedAt != nil && ac.AuthenticatedAt.Equal(sessionAuthTime)
		})).Return(nil)

		expectCeremonyConfirmed(ceremonyStore, rr, req)

		handler.ServeHTTP(rr, req)

		assert.Equal(t, minted, deviceCookieOf(t, rr).Value, "the device cookie holds the identifier the session was recorded with")
		assert.Equal(t, 43200, deviceCookieOf(t, rr).MaxAge, "the device cookie lives the max lifetime the session was started under, not the idle timeout")

		assert.Equal(t, http.StatusFound, rr.Code)
		assert.Equal(t, testBaseURL+"/auth/issue?ceremony="+testCeremonyID, rr.Header().Get("Location"))

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		userSessionManager.AssertExpectations(t)
		database.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
		permissionChecker.AssertExpectations(t)
	})

	// =====================================================================================
	// The OTP configuration generation is promoted onto the session this ceremony bound to,
	// once, here (#242 decision 3). The four subtests below are the four answers the two
	// gates can give between them.
	//
	// Everything upstream of here writes nothing: /auth/level2 captures onto the auth
	// context and /auth/level1completed only compares. This is the one place an obligation
	// is discharged, which is why an abandoned ceremony costs the visitor nothing.
	// =====================================================================================

	t.Run("Reuse arm promotes the captured generation onto the bound session", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		userSessionManager := handlersmocks.NewUserSessionManager(t)
		database := datamocks.NewDatabase(t)
		templateFS := fstest.MapFS{}
		auditLogger := handlersmocks.NewAuditLogger(t)
		permissionChecker := handlersmocks.NewPermissionChecker(t)

		handler := buildAuthCompletedGet(authCompletedGetDeps{
			pageRenderer:       pageRenderer,
			ceremonyStore:      ceremonyStore,
			userSessionManager: userSessionManager,
			database:           database,
			templateFS:         templateFS,
			auditLogger:        auditLogger,
			permissionChecker:  permissionChecker,
		})

		req, _ := http.NewRequest("GET", "/auth/completed?ceremony="+testCeremonyID, nil)
		req = withSessionSettings(req)
		rr := httptest.NewRecorder()

		// 4 rather than 0, so the assertion below cannot also pass against a hard-coded zero.
		captured := int64(4)
		authContext := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID: testCeremonyID,
			ClientID:   "test-client",
		})
		authContext.AuthState = ceremony.AuthStateAuthenticationCompleted
		authContext.UserID = 1
		authContext.Scope = "openid profile"
		authContext.AuthMethods = "pwd otp"
		authContext.Level2Generation = &captured
		authContext.Level2EvidenceGeneration = &captured

		sessionIdentifier := "test-session"
		ctx := reqctx.WithSessionIdentifier(req.Context(), sessionIdentifier)
		req = req.WithContext(ctx)

		ceremonyStore.On("GetAuthContext", mock.MatchedBy(func(r *http.Request) bool {
			id, ok := reqctx.SessionIdentifierFrom(r.Context())
			return ok && id == sessionIdentifier
		})).Return(authContext, nil)

		sessionAuthTime := time.Now().UTC().Add(-5 * time.Minute)
		userSession := &record.UserSession{
			ID:               9,
			UserID:           1,
			ACRLevel:         record.ACRLevel2Optional,
			AuthTime:         sessionAuthTime,
			Level2Generation: 3,
		}
		database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, sessionIdentifier).Return(userSession, nil)
		database.On("UserSessionLoadUser", mock.Anything, mock.Anything, userSession).Return(nil)

		client := &record.Client{
			ID:                       1,
			ClientIdentifier:         "test-client",
			ConsentRequired:          false,
			DefaultACRLevel:          record.ACRLevel2Optional,
			AuthorizationCodeEnabled: true,
		}
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(client, nil)

		// This ceremony's methods are "pwd otp" against a session holding none, so the bump
		// would raise the session's privilege and the browser session's identifier is
		// rotated first. Expected explicitly rather than allowed with Maybe(): the ordering
		// is the point of the rotation, and one that stopped happening at all would
		// otherwise be invisible from here (#266 decision 6). A rotation is preceded by the
		// staleness check, which finds nothing newer on the session here (#538).
		userSessionManager.On("AuthenticationIsStale", mock.Anything, sessionIdentifier, mock.Anything).
			Return(false, nil).Once()
		ceremonyStore.On("RegenerateSession", rr, req, testCeremonyID, int64(1)).Return(nil).Once()
		userSessionManager.On("HasValidUserSession", userSession, testIdleTimeoutInSeconds, testMaxLifetimeInSeconds, mock.AnythingOfType("*int64")).Return(true)
		// The captured generation is handed to BindUserSession so promotion runs inside the
		// binding transaction rather than as a second write after commit (#1172 decision 7).
		promoted := *userSession
		promoted.Level2Generation = 4
		userSessionManager.On("BindUserSession", mock.Anything, sessionIdentifier, int64(1),
			boundWith("pwd otp", record.ACRLevel2Optional), false, &captured, "").Return(&promoted, nil)

		auditLogger.On("Log", mock.Anything, audit.EventBumpedUserSession, mock.Anything).Return()

		user := &record.User{ID: 1, Enabled: true, OTPEnabled: true, Level2Generation: 4}
		database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(user, nil)

		permissionChecker.On("FilterOutScopesWhereUserIsNotAuthorized", mock.Anything, "openid profile", user).Return("openid profile", nil)

		ceremonyStore.On("SaveAuthContext", rr, req, mock.MatchedBy(func(ac *ceremony.AuthContext) bool {
			return ac.AuthState == ceremony.AuthStateReadyToIssueCode
		})).Return(nil)

		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusFound, rr.Code)
		assert.Equal(t, testBaseURL+"/auth/issue?ceremony="+testCeremonyID, rr.Header().Get("Location"))
		database.AssertNotCalled(t, "PromoteUserSessionLevel2Generation", mock.Anything, mock.Anything, mock.Anything, mock.Anything)

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		userSessionManager.AssertExpectations(t)
		database.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
		permissionChecker.AssertExpectations(t)
	})

	t.Run("Reuse arm promotes on a replacing bind when the target is above level 1", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		userSessionManager := handlersmocks.NewUserSessionManager(t)
		database := datamocks.NewDatabase(t)
		templateFS := fstest.MapFS{}
		auditLogger := handlersmocks.NewAuditLogger(t)
		permissionChecker := handlersmocks.NewPermissionChecker(t)

		handler := buildAuthCompletedGet(authCompletedGetDeps{
			pageRenderer:       pageRenderer,
			ceremonyStore:      ceremonyStore,
			userSessionManager: userSessionManager,
			database:           database,
			templateFS:         templateFS,
			auditLogger:        auditLogger,
			permissionChecker:  permissionChecker,
		})

		req, _ := http.NewRequest("GET", "/auth/completed?ceremony="+testCeremonyID, nil)
		req = withSessionSettings(req)
		rr := httptest.NewRecorder()

		captured := int64(4)
		pwdAuthTime := time.Now().UTC().Add(-time.Minute)
		authContext := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID: testCeremonyID,
			ClientID:   "test-client",
		})
		authContext.AuthState = ceremony.AuthStateAuthenticationCompleted
		authContext.UserID = 1
		authContext.Scope = "openid profile"
		authContext.AuthMethods = "pwd otp"
		authContext.AuthenticatedAt = &pwdAuthTime
		authContext.Level1VerifiedAt = &pwdAuthTime
		authContext.Level1AuthCompleted = true
		authContext.Level2Generation = &captured
		authContext.Level2EvidenceGeneration = &captured

		sessionIdentifier := "test-session"
		req = req.WithContext(reqctx.WithSessionIdentifier(req.Context(), sessionIdentifier))

		ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)

		userSession := &record.UserSession{
			ID:               9,
			UserID:           1,
			ACRLevel:         record.ACRLevel2Optional,
			AuthMethods:      "pwd otp",
			AuthTime:         time.Now().UTC().Add(-5 * time.Minute),
			Level2Generation: 3,
		}
		database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, sessionIdentifier).Return(userSession, nil)
		database.On("UserSessionLoadUser", mock.Anything, mock.Anything, userSession).Return(nil)

		client := &record.Client{
			ID:                       1,
			ClientIdentifier:         "test-client",
			ConsentRequired:          false,
			DefaultACRLevel:          record.ACRLevel2Optional,
			AuthorizationCodeEnabled: true,
		}
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(client, nil)

		userSessionManager.On("HasValidUserSession", userSession, testIdleTimeoutInSeconds, testMaxLifetimeInSeconds, mock.AnythingOfType("*int64")).Return(true)
		promoted := *userSession
		promoted.AuthTime = pwdAuthTime
		promoted.Level1AuthTime = pwdAuthTime
		promoted.Level2Generation = 4
		userSessionManager.On("BindUserSession", mock.Anything, sessionIdentifier, int64(1),
			boundWith("pwd otp", record.ACRLevel2Optional), true, &captured, "").Return(&promoted, nil).Once()

		auditLogger.On("Log", mock.Anything, audit.EventBumpedUserSession, mock.Anything).Return()
		ceremonyStore.On("RecordKeepSignedIn", rr, req, testCeremonyID, ceremony.KeepSignedIn{}).Return(nil).Once()

		user := &record.User{ID: 1, Enabled: true, OTPEnabled: true, Level2Generation: 4}
		database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(user, nil)
		database.On("GetUserPermissionScopes", mock.Anything, mock.Anything, int64(1)).Return(nil, nil).Once()
		permissionChecker.On("FilterOutScopesWhereUserIsNotAuthorized", mock.Anything, "openid profile", user).Return("openid profile", nil)

		ceremonyStore.On("SaveAuthContext", rr, req, mock.MatchedBy(func(ac *ceremony.AuthContext) bool {
			return ac.AuthState == ceremony.AuthStateReadyToIssueCode
		})).Return(nil)

		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusFound, rr.Code)
		database.AssertNotCalled(t, "PromoteUserSessionLevel2Generation", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		userSessionManager.AssertExpectations(t)
		database.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
		permissionChecker.AssertExpectations(t)
	})

	// The ACR gate. The password handler captures too, so a prompt=login ceremony at a level 1
	// client arrives here with a capture in hand having never addressed level 2. Promoting it
	// would discharge an obligation the ceremony never answered, and the user would keep their
	// second factor bypassed for the rest of the session's life.
	t.Run("Reuse arm does not promote when the target is level 1", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		userSessionManager := handlersmocks.NewUserSessionManager(t)
		database := datamocks.NewDatabase(t)
		templateFS := fstest.MapFS{}
		auditLogger := handlersmocks.NewAuditLogger(t)
		permissionChecker := handlersmocks.NewPermissionChecker(t)

		handler := buildAuthCompletedGet(authCompletedGetDeps{
			pageRenderer:       pageRenderer,
			ceremonyStore:      ceremonyStore,
			userSessionManager: userSessionManager,
			database:           database,
			templateFS:         templateFS,
			auditLogger:        auditLogger,
			permissionChecker:  permissionChecker,
		})

		req, _ := http.NewRequest("GET", "/auth/completed?ceremony="+testCeremonyID, nil)
		req = withSessionSettings(req)
		rr := httptest.NewRecorder()

		captured := int64(4)
		authContext := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID: testCeremonyID,
			ClientID:   "test-client",
		})
		authContext.AuthState = ceremony.AuthStateAuthenticationCompleted
		authContext.UserID = 1
		authContext.Scope = "openid profile"
		authContext.AuthMethods = "pwd"
		authContext.Level2Generation = &captured

		sessionIdentifier := "test-session"
		ctx := reqctx.WithSessionIdentifier(req.Context(), sessionIdentifier)
		req = req.WithContext(ctx)

		ceremonyStore.On("GetAuthContext", mock.MatchedBy(func(r *http.Request) bool {
			id, ok := reqctx.SessionIdentifierFrom(r.Context())
			return ok && id == sessionIdentifier
		})).Return(authContext, nil)

		sessionAuthTime := time.Now().UTC().Add(-5 * time.Minute)
		userSession := &record.UserSession{
			ID:               9,
			UserID:           1,
			ACRLevel:         record.ACRLevel1,
			AuthTime:         sessionAuthTime,
			Level2Generation: 3,
		}
		database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, sessionIdentifier).Return(userSession, nil)
		database.On("UserSessionLoadUser", mock.Anything, mock.Anything, userSession).Return(nil)

		client := &record.Client{
			ID:                       1,
			ClientIdentifier:         "test-client",
			ConsentRequired:          false,
			DefaultACRLevel:          record.ACRLevel1,
			AuthorizationCodeEnabled: true,
		}
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(client, nil)

		// This ceremony's methods are "pwd" against a session holding none, so the bump
		// would raise the session's privilege and the browser session's identifier is
		// rotated first. Expected explicitly rather than allowed with Maybe(): the ordering
		// is the point of the rotation, and one that stopped happening at all would
		// otherwise be invisible from here (#266 decision 6). A rotation is preceded by the
		// staleness check, which finds nothing newer on the session here (#538).
		userSessionManager.On("AuthenticationIsStale", mock.Anything, sessionIdentifier, mock.Anything).
			Return(false, nil).Once()
		ceremonyStore.On("RegenerateSession", rr, req, testCeremonyID, int64(1)).Return(nil).Once()
		userSessionManager.On("HasValidUserSession", userSession, testIdleTimeoutInSeconds, testMaxLifetimeInSeconds, mock.AnythingOfType("*int64")).Return(true)
		userSessionManager.On("BindUserSession", mock.Anything, sessionIdentifier, int64(1),
			boundWith("pwd", record.ACRLevel1), false, (*int64)(nil), "").Return(userSession, nil)

		auditLogger.On("Log", mock.Anything, audit.EventBumpedUserSession, mock.Anything).Return()

		user := &record.User{ID: 1, Enabled: true}
		database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(user, nil)

		permissionChecker.On("FilterOutScopesWhereUserIsNotAuthorized", mock.Anything, "openid profile", user).Return("openid profile", nil)

		ceremonyStore.On("SaveAuthContext", rr, req, mock.MatchedBy(func(ac *ceremony.AuthContext) bool {
			return ac.AuthState == ceremony.AuthStateReadyToIssueCode
		})).Return(nil)

		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusFound, rr.Code)
		database.AssertNotCalled(t, "PromoteUserSessionLevel2Generation", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
		assert.EqualValues(t, 3, userSession.Level2Generation,
			"the session must still owe its level 2 re-prompt")

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		userSessionManager.AssertExpectations(t)
		database.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
		permissionChecker.AssertExpectations(t)
	})

	// No capture means the ceremony never reached /auth/level2, which can only happen when the
	// snapshot already matched, so there is nothing to promote. It is also what an auth context
	// written by an older binary unmarshals to, and leaving the session as it stands is the
	// fail-closed answer there.
	t.Run("Reuse arm does not promote when the ceremony captured nothing", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		userSessionManager := handlersmocks.NewUserSessionManager(t)
		database := datamocks.NewDatabase(t)
		templateFS := fstest.MapFS{}
		auditLogger := handlersmocks.NewAuditLogger(t)
		permissionChecker := handlersmocks.NewPermissionChecker(t)

		handler := buildAuthCompletedGet(authCompletedGetDeps{
			pageRenderer:       pageRenderer,
			ceremonyStore:      ceremonyStore,
			userSessionManager: userSessionManager,
			database:           database,
			templateFS:         templateFS,
			auditLogger:        auditLogger,
			permissionChecker:  permissionChecker,
		})

		req, _ := http.NewRequest("GET", "/auth/completed?ceremony="+testCeremonyID, nil)
		req = withSessionSettings(req)
		rr := httptest.NewRecorder()

		// The methods and the generation of their code adopted from the session below.
		adoptedGeneration := int64(3)
		authContext := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID: testCeremonyID,
			ClientID:   "test-client",
		})
		authContext.AuthState = ceremony.AuthStateAuthenticationCompleted
		authContext.UserID = 1
		authContext.Scope = "openid profile"
		authContext.AuthMethods = "pwd otp"
		authContext.Level2EvidenceGeneration = &adoptedGeneration

		sessionIdentifier := "test-session"
		ctx := reqctx.WithSessionIdentifier(req.Context(), sessionIdentifier)
		req = req.WithContext(ctx)

		ceremonyStore.On("GetAuthContext", mock.MatchedBy(func(r *http.Request) bool {
			id, ok := reqctx.SessionIdentifierFrom(r.Context())
			return ok && id == sessionIdentifier
		})).Return(authContext, nil)

		sessionAuthTime := time.Now().UTC().Add(-5 * time.Minute)
		userSession := &record.UserSession{
			ID:               9,
			UserID:           1,
			ACRLevel:         record.ACRLevel2Optional,
			AuthTime:         sessionAuthTime,
			Level2Generation: 3,
		}
		database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, sessionIdentifier).Return(userSession, nil)
		database.On("UserSessionLoadUser", mock.Anything, mock.Anything, userSession).Return(nil)

		client := &record.Client{
			ID:                       1,
			ClientIdentifier:         "test-client",
			ConsentRequired:          false,
			DefaultACRLevel:          record.ACRLevel2Optional,
			AuthorizationCodeEnabled: true,
		}
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(client, nil)

		// This ceremony's methods are "pwd otp" against a session holding none, so the bump
		// would raise the session's privilege and the browser session's identifier is
		// rotated first. Expected explicitly rather than allowed with Maybe(): the ordering
		// is the point of the rotation, and one that stopped happening at all would
		// otherwise be invisible from here (#266 decision 6). A rotation is preceded by the
		// staleness check, which finds nothing newer on the session here (#538).
		userSessionManager.On("AuthenticationIsStale", mock.Anything, sessionIdentifier, mock.Anything).
			Return(false, nil).Once()
		ceremonyStore.On("RegenerateSession", rr, req, testCeremonyID, int64(1)).Return(nil).Once()
		userSessionManager.On("HasValidUserSession", userSession, testIdleTimeoutInSeconds, testMaxLifetimeInSeconds, mock.AnythingOfType("*int64")).Return(true)
		userSessionManager.On("BindUserSession", mock.Anything, sessionIdentifier, int64(1),
			boundWith("pwd otp", record.ACRLevel2Optional), false, (*int64)(nil), "").Return(userSession, nil)

		auditLogger.On("Log", mock.Anything, audit.EventBumpedUserSession, mock.Anything).Return()

		user := &record.User{ID: 1, Enabled: true, OTPEnabled: true, Level2Generation: 3}
		database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(user, nil)

		permissionChecker.On("FilterOutScopesWhereUserIsNotAuthorized", mock.Anything, "openid profile", user).Return("openid profile", nil)

		ceremonyStore.On("SaveAuthContext", rr, req, mock.MatchedBy(func(ac *ceremony.AuthContext) bool {
			return ac.AuthState == ceremony.AuthStateReadyToIssueCode
		})).Return(nil)

		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusFound, rr.Code)
		database.AssertNotCalled(t, "PromoteUserSessionLevel2Generation", mock.Anything, mock.Anything, mock.Anything, mock.Anything)

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		userSessionManager.AssertExpectations(t)
		database.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
		permissionChecker.AssertExpectations(t)
	})

	// The create arm hands the captured value to StartNewUserSession, which writes it on
	// insert. 4 rather than 0 so the expectation cannot pass against a hard-coded zero, and
	// distinct from the auth state generation beside it so the two cannot be crossed.
	t.Run("Create arm forwards the captured generation to the new session", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		userSessionManager := handlersmocks.NewUserSessionManager(t)
		database := datamocks.NewDatabase(t)
		templateFS := fstest.MapFS{}
		auditLogger := handlersmocks.NewAuditLogger(t)
		permissionChecker := handlersmocks.NewPermissionChecker(t)

		handler := buildAuthCompletedGet(authCompletedGetDeps{
			pageRenderer:       pageRenderer,
			ceremonyStore:      ceremonyStore,
			userSessionManager: userSessionManager,
			database:           database,
			templateFS:         templateFS,
			auditLogger:        auditLogger,
			permissionChecker:  permissionChecker,
		})

		req, _ := http.NewRequest("GET", "/auth/completed?ceremony="+testCeremonyID, nil)
		req = withSessionSettings(req)
		rr := httptest.NewRecorder()

		captured := int64(4)
		pwdAuthTime := time.Now().UTC()
		authContext := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID: testCeremonyID,
			ClientID:   "test-client",
		})
		authContext.AuthState = ceremony.AuthStateAuthenticationCompleted
		authContext.UserID = 1
		authContext.Scope = "openid profile"
		authContext.AuthMethods = "pwd otp"
		authContext.AuthStateGeneration = 7
		authContext.Level2Generation = &captured
		authContext.Level2EvidenceGeneration = &captured
		authContext.AuthenticatedAt = &pwdAuthTime
		authContext.Level1VerifiedAt = &pwdAuthTime
		authContext.Level1AuthCompleted = true

		sessionIdentifier := "new-test-session"
		ctx := reqctx.WithSessionIdentifier(req.Context(), sessionIdentifier)
		req = req.WithContext(ctx)

		ceremonyStore.On("GetAuthContext", mock.MatchedBy(func(r *http.Request) bool {
			id, ok := reqctx.SessionIdentifierFrom(r.Context())
			return ok && id == sessionIdentifier
		})).Return(authContext, nil)

		database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, sessionIdentifier).Return(nil, nil)
		database.On("UserSessionLoadUser", mock.Anything, mock.Anything, (*record.UserSession)(nil)).Return(nil)

		client := &record.Client{
			ID:                       1,
			ClientIdentifier:         "test-client",
			ConsentRequired:          false,
			DefaultACRLevel:          record.ACRLevel2Optional,
			AuthorizationCodeEnabled: true,
		}
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(client, nil)

		userSessionManager.On("HasValidUserSession", (*record.UserSession)(nil), testIdleTimeoutInSeconds, testMaxLifetimeInSeconds, mock.AnythingOfType("*int64")).Return(false)

		newUserSession := &record.UserSession{
			ID:                1,
			SessionIdentifier: "new-session-of-user-1",
			UserID:            1,
			ACRLevel:          record.ACRLevel2Optional,
			AuthTime:          time.Now().UTC(),
			Level2Generation:  4,
		}
		var minted string
		userSessionManager.On("StartNewUserSession", theContextOf(req), int64(1),
			signedInWith(usersession.Authentication{
				UserID: 1, AuthMethods: "pwd otp", ACRLevel: record.ACRLevel2Optional,
				AuthTime: &pwdAuthTime, Level1AuthTime: &pwdAuthTime,
				Level2Evidence: signinmethods.Level2Evidence{Claimed: true, Generation: &captured},
			}), int64(7), &captured, aNewDeviceOf(req, &minted), "", (*record.UserSession)(nil), testSessionSettings).Return(newUserSession, nil, nil)
		expectNewSessionBound(ceremonyStore, rr, req, 1, "new-session-of-user-1")

		auditLogger.On("Log", mock.Anything, audit.EventStartedNewUserSession, mock.Anything).Return()

		user := &record.User{ID: 1, Enabled: true, OTPEnabled: true, AuthStateGeneration: 7, Level2Generation: 4}
		database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(user, nil)
		database.On("GetUserPermissionScopes", mock.Anything, mock.Anything, int64(1)).Return(nil, nil).Once()

		permissionChecker.On("FilterOutScopesWhereUserIsNotAuthorized", mock.Anything, "openid profile", user).Return("openid profile", nil)

		ceremonyStore.On("SaveAuthContext", rr, req, mock.MatchedBy(func(ac *ceremony.AuthContext) bool {
			return ac.AuthState == ceremony.AuthStateReadyToIssueCode
		})).Return(nil)

		expectCeremonyConfirmed(ceremonyStore, rr, req)

		handler.ServeHTTP(rr, req)

		assert.Equal(t, minted, deviceCookieOf(t, rr).Value, "the device cookie holds the identifier the session was recorded with")

		assert.Equal(t, http.StatusFound, rr.Code)
		// The create arm never calls the promote: StartNewUserSession writes the column on
		// insert, and a second write would be a no-op at best and a race at worst.
		database.AssertNotCalled(t, "PromoteUserSessionLevel2Generation", mock.Anything, mock.Anything, mock.Anything, mock.Anything)

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		userSessionManager.AssertExpectations(t)
		database.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
		permissionChecker.AssertExpectations(t)
	})

	t.Run("Error in GetAuthContext", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		userSessionManager := handlersmocks.NewUserSessionManager(t)
		database := datamocks.NewDatabase(t)
		templateFS := fstest.MapFS{}
		auditLogger := handlersmocks.NewAuditLogger(t)
		permissionChecker := handlersmocks.NewPermissionChecker(t)

		handler := buildAuthCompletedGet(authCompletedGetDeps{
			pageRenderer:       pageRenderer,
			ceremonyStore:      ceremonyStore,
			userSessionManager: userSessionManager,
			database:           database,
			templateFS:         templateFS,
			auditLogger:        auditLogger,
			permissionChecker:  permissionChecker,
		})

		req, _ := http.NewRequest("GET", "/auth/completed?ceremony="+testCeremonyID, nil)
		req = withSessionSettings(req)
		rr := httptest.NewRecorder()

		expectedError := errors.New("auth context error")
		ceremonyStore.On("GetAuthContext", mock.Anything).Return(nil, expectedError)

		pageRenderer.On("InternalServerError", rr, req, mock.MatchedBy(func(err error) bool {
			return err.Error() == expectedError.Error()
		})).Return()

		handler.ServeHTTP(rr, req)

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
	})

	t.Run("Invalid AuthState", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		userSessionManager := handlersmocks.NewUserSessionManager(t)
		database := datamocks.NewDatabase(t)
		templateFS := fstest.MapFS{}
		auditLogger := handlersmocks.NewAuditLogger(t)
		permissionChecker := handlersmocks.NewPermissionChecker(t)

		handler := buildAuthCompletedGet(authCompletedGetDeps{
			pageRenderer:       pageRenderer,
			ceremonyStore:      ceremonyStore,
			userSessionManager: userSessionManager,
			database:           database,
			templateFS:         templateFS,
			auditLogger:        auditLogger,
			permissionChecker:  permissionChecker,
		})

		req, _ := http.NewRequest("GET", "/auth/completed?ceremony="+testCeremonyID, nil)
		req = withSessionSettings(req)
		rr := httptest.NewRecorder()

		authContext := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID: testCeremonyID,
		})
		authContext.AuthState = ceremony.AuthStateReadyToIssueCode
		ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)

		expectAuthStateMismatch(t, pageRenderer, rr, req)

		handler.ServeHTTP(rr, req)

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
	})

	t.Run("Client is nil", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		userSessionManager := handlersmocks.NewUserSessionManager(t)
		database := datamocks.NewDatabase(t)
		templateFS := fstest.MapFS{}
		auditLogger := handlersmocks.NewAuditLogger(t)
		permissionChecker := handlersmocks.NewPermissionChecker(t)

		handler := buildAuthCompletedGet(authCompletedGetDeps{
			pageRenderer:       pageRenderer,
			ceremonyStore:      ceremonyStore,
			userSessionManager: userSessionManager,
			database:           database,
			templateFS:         templateFS,
			auditLogger:        auditLogger,
			permissionChecker:  permissionChecker,
		})

		req, _ := http.NewRequest("GET", "/auth/completed?ceremony="+testCeremonyID, nil)
		req = withSessionSettings(req)
		rr := httptest.NewRecorder()

		authContext := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID: testCeremonyID,
			ClientID:   "test-client",
		})
		authContext.AuthState = ceremony.AuthStateAuthenticationCompleted
		ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)

		sessionIdentifier := "test-session"
		ctx := reqctx.WithSessionIdentifier(req.Context(), sessionIdentifier)
		req = req.WithContext(ctx)

		database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, sessionIdentifier).Return(nil, nil)
		database.On("UserSessionLoadUser", mock.Anything, mock.Anything, (*record.UserSession)(nil)).Return(nil)
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(nil, nil)

		pageRenderer.On("InternalServerError", rr, req, mock.MatchedBy(func(err error) bool {
			return strings.Contains(err.Error(), "client test-client not found")
		})).Return()

		handler.ServeHTTP(rr, req)

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		database.AssertExpectations(t)
	})

	t.Run("User is not enabled", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		userSessionManager := handlersmocks.NewUserSessionManager(t)
		database := datamocks.NewDatabase(t)
		stubRegisteredRedirectURI(database, "https://example.com/callback")
		templateFS := fstest.MapFS{}
		auditLogger := handlersmocks.NewAuditLogger(t)
		permissionChecker := handlersmocks.NewPermissionChecker(t)

		handler := buildAuthCompletedGet(authCompletedGetDeps{
			pageRenderer:       pageRenderer,
			ceremonyStore:      ceremonyStore,
			userSessionManager: userSessionManager,
			database:           database,
			templateFS:         templateFS,
			auditLogger:        auditLogger,
			permissionChecker:  permissionChecker,
		})

		req, _ := http.NewRequest("GET", "/auth/completed?ceremony="+testCeremonyID, nil)
		req = withSessionSettings(req)
		rr := httptest.NewRecorder()

		// SSO reuse: AuthenticatedAt is nil
		authContext := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID:   testCeremonyID,
			ClientID:     "test-client",
			ResponseMode: "query",
			RedirectURI:  "https://example.com/callback",
			State:        "some-state",
		})
		authContext.AuthState = ceremony.AuthStateAuthenticationCompleted
		authContext.UserID = 1
		authContext.Scope = "openid profile"

		sessionIdentifier := "test-session"
		ctx := reqctx.WithSessionIdentifier(req.Context(), sessionIdentifier)
		req = req.WithContext(ctx)

		ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)

		sessionAuthTime := time.Now().UTC().Add(-5 * time.Minute)
		userSession := &record.UserSession{
			ID:       1,
			UserID:   1,
			ACRLevel: record.ACRLevel1,
			AuthTime: sessionAuthTime,
		}
		database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, sessionIdentifier).Return(userSession, nil)
		database.On("UserSessionLoadUser", mock.Anything, mock.Anything, userSession).Return(nil)

		client := &record.Client{
			ID:                       1,
			ClientIdentifier:         "test-client",
			ConsentRequired:          false,
			DefaultACRLevel:          record.ACRLevel1,
			AuthorizationCodeEnabled: true,
		}
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(client, nil)

		userSessionManager.On("HasValidUserSession", userSession, testIdleTimeoutInSeconds, testMaxLifetimeInSeconds, mock.AnythingOfType("*int64")).Return(true)

		user := &record.User{
			ID:      1,
			Enabled: false,
		}
		database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(user, nil)

		auditLogger.On("Log", mock.Anything, audit.EventUserDisabled, map[string]interface{}{
			"user_id": int64(1),
		}).Return()

		// The clear has to reach the browser, so it must happen before the response is
		// committed. rr.Header() is the live map the handler and this stub share, so it shows
		// the sentinel under either ordering; rr.Result() reads the snapshot taken when the
		// status line was written, which is the only unit-tier view that tells them apart.
		const clearedContextCookie = "cleared-auth-context"
		ceremonyStore.On("ClearAuthContext", rr, req, testCeremonyID).Run(func(args mock.Arguments) {
			args.Get(0).(http.ResponseWriter).Header().Set("Set-Cookie", clearedContextCookie)
		}).Return(nil)

		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusFound, rr.Code)

		// Check redirection URL
		location, _ := rr.Result().Location()
		assert.Equal(t, "https://example.com/callback", location.Scheme+"://"+location.Host+location.Path)

		// Check query parameters
		query := location.Query()
		assert.Equal(t, "access_denied", query.Get("error"))
		assert.Contains(t, query.Get("error_description"), "The user account is disabled")
		assert.Equal(t, "some-state", query.Get("state"))

		assert.Equal(t, clearedContextCookie, rr.Result().Header.Get("Set-Cookie"),
			"the auth context must be cleared before the client response is committed")

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		userSessionManager.AssertExpectations(t)
		database.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
		permissionChecker.AssertExpectations(t)
	})

	t.Run("User is not enabled, failing clear - server_error to the client", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		userSessionManager := handlersmocks.NewUserSessionManager(t)
		database := datamocks.NewDatabase(t)
		stubRegisteredRedirectURI(database, "https://example.com/callback")
		templateFS := fstest.MapFS{}
		auditLogger := handlersmocks.NewAuditLogger(t)
		permissionChecker := handlersmocks.NewPermissionChecker(t)

		handler := buildAuthCompletedGet(authCompletedGetDeps{
			pageRenderer:       pageRenderer,
			ceremonyStore:      ceremonyStore,
			userSessionManager: userSessionManager,
			database:           database,
			templateFS:         templateFS,
			auditLogger:        auditLogger,
			permissionChecker:  permissionChecker,
		})

		req, _ := http.NewRequest("GET", "/auth/completed?ceremony="+testCeremonyID, nil)
		req = withSessionSettings(req)
		rr := httptest.NewRecorder()

		authContext := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID:   testCeremonyID,
			ClientID:     "test-client",
			ResponseMode: "query",
			RedirectURI:  "https://example.com/callback",
			State:        "some-state",
		})
		authContext.AuthState = ceremony.AuthStateAuthenticationCompleted
		authContext.UserID = 1
		authContext.Scope = "openid profile"

		sessionIdentifier := "test-session"
		ctx := reqctx.WithSessionIdentifier(req.Context(), sessionIdentifier)
		req = req.WithContext(ctx)

		ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)

		userSession := &record.UserSession{
			ID:       1,
			UserID:   1,
			ACRLevel: record.ACRLevel1,
			AuthTime: time.Now().UTC().Add(-5 * time.Minute),
		}
		database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, sessionIdentifier).Return(userSession, nil)
		database.On("UserSessionLoadUser", mock.Anything, mock.Anything, userSession).Return(nil)

		client := &record.Client{
			ID:                       1,
			ClientIdentifier:         "test-client",
			DefaultACRLevel:          record.ACRLevel1,
			AuthorizationCodeEnabled: true,
		}
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(client, nil)

		userSessionManager.On("HasValidUserSession", userSession, testIdleTimeoutInSeconds, testMaxLifetimeInSeconds, mock.AnythingOfType("*int64")).Return(true)

		user := &record.User{
			ID:      1,
			Enabled: false,
		}
		database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(user, nil)

		auditLogger.On("Log", mock.Anything, audit.EventUserDisabled, map[string]interface{}{
			"user_id": int64(1),
		}).Return()

		// A failed clear writes no cookie, so the browser keeps the auth context whatever the
		// handler does next. The client is still owed its error response, and server_error is
		// the code RFC 6749 4.1.2.1 mints for a fault that cannot travel as a 500.
		ceremonyStore.On("ClearAuthContext", rr, req, testCeremonyID).Return(errors.New("the session store is unreachable"))

		handler.ServeHTTP(rr, req)

		// pageRenderer has no InternalServerError expectation, so the mock fails the test if the
		// handler answers with a bare 500 instead of redirecting the client.
		assert.Equal(t, http.StatusFound, rr.Code)
		location := rr.Result().Header.Get("Location")
		assert.Contains(t, location, "error=server_error")
		assert.Contains(t, location, "error_description=Internal+server+error")
		assert.NotContains(t, location, "access_denied")

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		userSessionManager.AssertExpectations(t)
		database.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
		permissionChecker.AssertExpectations(t)
	})

	t.Run("User is not enabled, failing clear and an unusable form_post template - last-resort 500", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		userSessionManager := handlersmocks.NewUserSessionManager(t)
		database := datamocks.NewDatabase(t)
		stubRegisteredRedirectURI(database, "https://example.com/callback")
		auditLogger := handlersmocks.NewAuditLogger(t)
		permissionChecker := handlersmocks.NewPermissionChecker(t)

		// Deliberately malformed, an unclosed action, so template.ParseFS fails and
		// redirToClientWithError returns "unable to parse template" instead of committing.
		// form_post is the only response mode whose arm can fail after the redirect URI has
		// been validated, so it is how this branch is reached at all.
		templateFS := fstest.MapFS{
			"form_post.html": {Data: []byte(`<form action="{{ .redirectURI`)},
		}

		handler := buildAuthCompletedGet(authCompletedGetDeps{
			pageRenderer:       pageRenderer,
			ceremonyStore:      ceremonyStore,
			userSessionManager: userSessionManager,
			database:           database,
			templateFS:         templateFS,
			auditLogger:        auditLogger,
			permissionChecker:  permissionChecker,
		})

		req, _ := http.NewRequest("GET", "/auth/completed?ceremony="+testCeremonyID, nil)
		req = withSessionSettings(req)
		rr := httptest.NewRecorder()

		authContext := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID:   testCeremonyID,
			ClientID:     "test-client",
			ResponseMode: "form_post",
			RedirectURI:  "https://example.com/callback",
			State:        "some-state",
		})
		authContext.AuthState = ceremony.AuthStateAuthenticationCompleted
		authContext.UserID = 1
		authContext.Scope = "openid profile"

		sessionIdentifier := "test-session"
		ctx := reqctx.WithSessionIdentifier(req.Context(), sessionIdentifier)
		req = req.WithContext(ctx)

		ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)

		userSession := &record.UserSession{
			ID:       1,
			UserID:   1,
			ACRLevel: record.ACRLevel1,
			AuthTime: time.Now().UTC().Add(-5 * time.Minute),
		}
		database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, sessionIdentifier).Return(userSession, nil)
		database.On("UserSessionLoadUser", mock.Anything, mock.Anything, userSession).Return(nil)

		client := &record.Client{
			ID:                       1,
			ClientIdentifier:         "test-client",
			DefaultACRLevel:          record.ACRLevel1,
			AuthorizationCodeEnabled: true,
		}
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(client, nil)

		userSessionManager.On("HasValidUserSession", userSession, testIdleTimeoutInSeconds, testMaxLifetimeInSeconds, mock.AnythingOfType("*int64")).Return(true)

		user := &record.User{
			ID:      1,
			Enabled: false,
		}
		database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(user, nil)

		auditLogger.On("Log", mock.Anything, audit.EventUserDisabled, map[string]interface{}{
			"user_id": int64(1),
		}).Return()

		ceremonyStore.On("ClearAuthContext", rr, req, testCeremonyID).Return(errors.New("the session store is unreachable"))

		// The clear failed and the server_error response the client is owed cannot be built
		// either, so there is nowhere left to send it and the 500 is the last resort. Without
		// this expectation the handler would answer nothing at all.
		pageRenderer.On("InternalServerError", rr, req, mock.MatchedBy(func(err error) bool {
			return strings.Contains(err.Error(), "unable to parse template")
		})).Once()

		handler.ServeHTTP(rr, req)

		// Nothing reached the client: the form_post arm fails before it writes, and the 500 is
		// the mock's, so no redirect is committed.
		assert.Empty(t, rr.Result().Header.Get("Location"))

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		userSessionManager.AssertExpectations(t)
		database.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
		permissionChecker.AssertExpectations(t)
	})

	t.Run("User is not enabled, unusable form_post template - 500 when the refusal itself cannot be sent", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		userSessionManager := handlersmocks.NewUserSessionManager(t)
		database := datamocks.NewDatabase(t)
		stubRegisteredRedirectURI(database, "https://example.com/callback")
		auditLogger := handlersmocks.NewAuditLogger(t)
		permissionChecker := handlersmocks.NewPermissionChecker(t)

		templateFS := fstest.MapFS{
			"form_post.html": {Data: []byte(`<form action="{{ .redirectURI`)},
		}

		handler := buildAuthCompletedGet(authCompletedGetDeps{
			pageRenderer:       pageRenderer,
			ceremonyStore:      ceremonyStore,
			userSessionManager: userSessionManager,
			database:           database,
			templateFS:         templateFS,
			auditLogger:        auditLogger,
			permissionChecker:  permissionChecker,
		})

		req, _ := http.NewRequest("GET", "/auth/completed?ceremony="+testCeremonyID, nil)
		req = withSessionSettings(req)
		rr := httptest.NewRecorder()

		authContext := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID:   testCeremonyID,
			ClientID:     "test-client",
			ResponseMode: "form_post",
			RedirectURI:  "https://example.com/callback",
			State:        "some-state",
		})
		authContext.AuthState = ceremony.AuthStateAuthenticationCompleted
		authContext.UserID = 1
		authContext.Scope = "openid profile"

		sessionIdentifier := "test-session"
		ctx := reqctx.WithSessionIdentifier(req.Context(), sessionIdentifier)
		req = req.WithContext(ctx)

		ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)

		userSession := &record.UserSession{
			ID:       1,
			UserID:   1,
			ACRLevel: record.ACRLevel1,
			AuthTime: time.Now().UTC().Add(-5 * time.Minute),
		}
		database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, sessionIdentifier).Return(userSession, nil)
		database.On("UserSessionLoadUser", mock.Anything, mock.Anything, userSession).Return(nil)

		client := &record.Client{
			ID:                       1,
			ClientIdentifier:         "test-client",
			DefaultACRLevel:          record.ACRLevel1,
			AuthorizationCodeEnabled: true,
		}
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(client, nil)

		userSessionManager.On("HasValidUserSession", userSession, testIdleTimeoutInSeconds, testMaxLifetimeInSeconds, mock.AnythingOfType("*int64")).Return(true)

		user := &record.User{
			ID:      1,
			Enabled: false,
		}
		database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(user, nil)

		auditLogger.On("Log", mock.Anything, audit.EventUserDisabled, map[string]interface{}{
			"user_id": int64(1),
		}).Return()

		// The other half of the same family: here the clear succeeds and it is the ordinary
		// refusal that cannot be committed. This is the site's second and pre-existing 500,
		// pinned separately so a future edit cannot delete either copy unnoticed.
		ceremonyStore.On("ClearAuthContext", rr, req, testCeremonyID).Return(nil)

		pageRenderer.On("InternalServerError", rr, req, mock.MatchedBy(func(err error) bool {
			return strings.Contains(err.Error(), "unable to parse template")
		})).Once()

		handler.ServeHTTP(rr, req)

		assert.Empty(t, rr.Result().Header.Get("Location"))

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		userSessionManager.AssertExpectations(t)
		database.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
		permissionChecker.AssertExpectations(t)
	})

	t.Run("authContext.Scope is filtered and becomes empty", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		userSessionManager := handlersmocks.NewUserSessionManager(t)
		database := datamocks.NewDatabase(t)
		stubRegisteredRedirectURI(database, "https://example.com/callback")
		templateFS := fstest.MapFS{}
		auditLogger := handlersmocks.NewAuditLogger(t)
		permissionChecker := handlersmocks.NewPermissionChecker(t)

		handler := buildAuthCompletedGet(authCompletedGetDeps{
			pageRenderer:       pageRenderer,
			ceremonyStore:      ceremonyStore,
			userSessionManager: userSessionManager,
			database:           database,
			templateFS:         templateFS,
			auditLogger:        auditLogger,
			permissionChecker:  permissionChecker,
		})

		req, _ := http.NewRequest("GET", "/auth/completed?ceremony="+testCeremonyID, nil)
		req = withSessionSettings(req)
		rr := httptest.NewRecorder()

		// SSO reuse: AuthenticatedAt is nil
		authContext := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID:   testCeremonyID,
			ClientID:     "test-client",
			ResponseMode: "query",
			RedirectURI:  "https://example.com/callback",
			State:        "some-state",
		})
		authContext.AuthState = ceremony.AuthStateAuthenticationCompleted
		authContext.UserID = 1
		authContext.Scope = "openid profile"

		sessionIdentifier := "test-session"
		ctx := reqctx.WithSessionIdentifier(req.Context(), sessionIdentifier)
		req = req.WithContext(ctx)

		ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)

		sessionAuthTime := time.Now().UTC().Add(-5 * time.Minute)
		userSession := &record.UserSession{
			ID:       1,
			UserID:   1,
			ACRLevel: record.ACRLevel1,
			AuthTime: sessionAuthTime,
		}
		database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, sessionIdentifier).Return(userSession, nil)
		database.On("UserSessionLoadUser", mock.Anything, mock.Anything, userSession).Return(nil)

		client := &record.Client{
			ID:                       1,
			ClientIdentifier:         "test-client",
			ConsentRequired:          false,
			DefaultACRLevel:          record.ACRLevel1,
			AuthorizationCodeEnabled: true,
		}
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(client, nil)

		userSessionManager.On("HasValidUserSession", userSession, testIdleTimeoutInSeconds, testMaxLifetimeInSeconds, mock.AnythingOfType("*int64")).Return(true)
		userSessionManager.On("BindUserSession", mock.Anything, sessionIdentifier, int64(1),
			boundWith("", record.ACRLevel1), mock.Anything, (*int64)(nil), "").Return(userSession, nil)

		// SSO reuse: no UpdateUserSession call (AuthTime is NOT refreshed)

		auditLogger.On("Log", mock.Anything, audit.EventBumpedUserSession, mock.Anything).Return()

		user := &record.User{
			ID:      1,
			Enabled: true,
		}
		database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(user, nil)

		// Simulate the scope being filtered to an empty string
		permissionChecker.On("FilterOutScopesWhereUserIsNotAuthorized", mock.Anything, "openid profile", user).Return("", nil)

		// Same sentinel as the disabled-user case, for the second refusal in this handler.
		const clearedContextCookie = "cleared-auth-context"
		ceremonyStore.On("ClearAuthContext", rr, req, testCeremonyID).Run(func(args mock.Arguments) {
			args.Get(0).(http.ResponseWriter).Header().Set("Set-Cookie", clearedContextCookie)
		}).Return(nil)

		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusFound, rr.Code)

		// Check redirection URL
		location, _ := rr.Result().Location()
		assert.Equal(t, "https://example.com/callback", location.Scheme+"://"+location.Host+location.Path)

		// Check query parameters
		query := location.Query()
		assert.Equal(t, "access_denied", query.Get("error"))
		assert.Contains(t, query.Get("error_description"), "The user is not authorized to access any of the requested scopes")
		assert.Equal(t, "some-state", query.Get("state"))

		assert.Equal(t, clearedContextCookie, rr.Result().Header.Get("Set-Cookie"),
			"the auth context must be cleared before the client response is committed")

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		userSessionManager.AssertExpectations(t)
		database.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
		permissionChecker.AssertExpectations(t)
	})

	t.Run("Scope filtered to empty with a failing clear - server_error to the client", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		userSessionManager := handlersmocks.NewUserSessionManager(t)
		database := datamocks.NewDatabase(t)
		stubRegisteredRedirectURI(database, "https://example.com/callback")
		templateFS := fstest.MapFS{}
		auditLogger := handlersmocks.NewAuditLogger(t)
		permissionChecker := handlersmocks.NewPermissionChecker(t)

		handler := buildAuthCompletedGet(authCompletedGetDeps{
			pageRenderer:       pageRenderer,
			ceremonyStore:      ceremonyStore,
			userSessionManager: userSessionManager,
			database:           database,
			templateFS:         templateFS,
			auditLogger:        auditLogger,
			permissionChecker:  permissionChecker,
		})

		req, _ := http.NewRequest("GET", "/auth/completed?ceremony="+testCeremonyID, nil)
		req = withSessionSettings(req)
		rr := httptest.NewRecorder()

		authContext := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID:   testCeremonyID,
			ClientID:     "test-client",
			ResponseMode: "query",
			RedirectURI:  "https://example.com/callback",
			State:        "some-state",
		})
		authContext.AuthState = ceremony.AuthStateAuthenticationCompleted
		authContext.UserID = 1
		authContext.Scope = "openid profile"

		sessionIdentifier := "test-session"
		ctx := reqctx.WithSessionIdentifier(req.Context(), sessionIdentifier)
		req = req.WithContext(ctx)

		ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)

		userSession := &record.UserSession{
			ID:       1,
			UserID:   1,
			ACRLevel: record.ACRLevel1,
			AuthTime: time.Now().UTC().Add(-5 * time.Minute),
		}
		database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, sessionIdentifier).Return(userSession, nil)
		database.On("UserSessionLoadUser", mock.Anything, mock.Anything, userSession).Return(nil)

		client := &record.Client{
			ID:                       1,
			ClientIdentifier:         "test-client",
			DefaultACRLevel:          record.ACRLevel1,
			AuthorizationCodeEnabled: true,
		}
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(client, nil)

		userSessionManager.On("HasValidUserSession", userSession, testIdleTimeoutInSeconds, testMaxLifetimeInSeconds, mock.AnythingOfType("*int64")).Return(true)
		userSessionManager.On("BindUserSession", mock.Anything, sessionIdentifier, int64(1),
			boundWith("", record.ACRLevel1), mock.Anything, (*int64)(nil), "").Return(userSession, nil)

		auditLogger.On("Log", mock.Anything, audit.EventBumpedUserSession, mock.Anything).Return()

		user := &record.User{
			ID:      1,
			Enabled: true,
		}
		database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(user, nil)

		permissionChecker.On("FilterOutScopesWhereUserIsNotAuthorized", mock.Anything, "openid profile", user).Return("", nil)

		ceremonyStore.On("ClearAuthContext", rr, req, testCeremonyID).Return(errors.New("the session store is unreachable"))

		handler.ServeHTTP(rr, req)

		// pageRenderer has no InternalServerError expectation, so the mock fails the test if the
		// handler answers with a bare 500 instead of redirecting the client.
		assert.Equal(t, http.StatusFound, rr.Code)
		location := rr.Result().Header.Get("Location")
		assert.Contains(t, location, "error=server_error")
		assert.Contains(t, location, "error_description=Internal+server+error")
		assert.NotContains(t, location, "access_denied")

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		userSessionManager.AssertExpectations(t)
		database.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
		permissionChecker.AssertExpectations(t)
	})

	t.Run("Scope filtered to empty with a failing clear and an unusable form_post template - last-resort 500", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		userSessionManager := handlersmocks.NewUserSessionManager(t)
		database := datamocks.NewDatabase(t)
		stubRegisteredRedirectURI(database, "https://example.com/callback")
		auditLogger := handlersmocks.NewAuditLogger(t)
		permissionChecker := handlersmocks.NewPermissionChecker(t)

		templateFS := fstest.MapFS{
			"form_post.html": {Data: []byte(`<form action="{{ .redirectURI`)},
		}

		handler := buildAuthCompletedGet(authCompletedGetDeps{
			pageRenderer:       pageRenderer,
			ceremonyStore:      ceremonyStore,
			userSessionManager: userSessionManager,
			database:           database,
			templateFS:         templateFS,
			auditLogger:        auditLogger,
			permissionChecker:  permissionChecker,
		})

		req, _ := http.NewRequest("GET", "/auth/completed?ceremony="+testCeremonyID, nil)
		req = withSessionSettings(req)
		rr := httptest.NewRecorder()

		authContext := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID:   testCeremonyID,
			ClientID:     "test-client",
			ResponseMode: "form_post",
			RedirectURI:  "https://example.com/callback",
			State:        "some-state",
		})
		authContext.AuthState = ceremony.AuthStateAuthenticationCompleted
		authContext.UserID = 1
		authContext.Scope = "openid profile"

		sessionIdentifier := "test-session"
		ctx := reqctx.WithSessionIdentifier(req.Context(), sessionIdentifier)
		req = req.WithContext(ctx)

		ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)

		userSession := &record.UserSession{
			ID:       1,
			UserID:   1,
			ACRLevel: record.ACRLevel1,
			AuthTime: time.Now().UTC().Add(-5 * time.Minute),
		}
		database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, sessionIdentifier).Return(userSession, nil)
		database.On("UserSessionLoadUser", mock.Anything, mock.Anything, userSession).Return(nil)

		client := &record.Client{
			ID:                       1,
			ClientIdentifier:         "test-client",
			DefaultACRLevel:          record.ACRLevel1,
			AuthorizationCodeEnabled: true,
		}
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(client, nil)

		userSessionManager.On("HasValidUserSession", userSession, testIdleTimeoutInSeconds, testMaxLifetimeInSeconds, mock.AnythingOfType("*int64")).Return(true)
		userSessionManager.On("BindUserSession", mock.Anything, sessionIdentifier, int64(1),
			boundWith("", record.ACRLevel1), mock.Anything, (*int64)(nil), "").Return(userSession, nil)

		auditLogger.On("Log", mock.Anything, audit.EventBumpedUserSession, mock.Anything).Return()

		user := &record.User{
			ID:      1,
			Enabled: true,
		}
		database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(user, nil)

		permissionChecker.On("FilterOutScopesWhereUserIsNotAuthorized", mock.Anything, "openid profile", user).Return("", nil)

		ceremonyStore.On("ClearAuthContext", rr, req, testCeremonyID).Return(errors.New("the session store is unreachable"))

		pageRenderer.On("InternalServerError", rr, req, mock.MatchedBy(func(err error) bool {
			return strings.Contains(err.Error(), "unable to parse template")
		})).Once()

		handler.ServeHTTP(rr, req)

		assert.Empty(t, rr.Result().Header.Get("Location"))

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		userSessionManager.AssertExpectations(t)
		database.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
		permissionChecker.AssertExpectations(t)
	})

	t.Run("Scope filtered to empty with an unusable form_post template - 500 when the refusal itself cannot be sent", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		userSessionManager := handlersmocks.NewUserSessionManager(t)
		database := datamocks.NewDatabase(t)
		stubRegisteredRedirectURI(database, "https://example.com/callback")
		auditLogger := handlersmocks.NewAuditLogger(t)
		permissionChecker := handlersmocks.NewPermissionChecker(t)

		templateFS := fstest.MapFS{
			"form_post.html": {Data: []byte(`<form action="{{ .redirectURI`)},
		}

		handler := buildAuthCompletedGet(authCompletedGetDeps{
			pageRenderer:       pageRenderer,
			ceremonyStore:      ceremonyStore,
			userSessionManager: userSessionManager,
			database:           database,
			templateFS:         templateFS,
			auditLogger:        auditLogger,
			permissionChecker:  permissionChecker,
		})

		req, _ := http.NewRequest("GET", "/auth/completed?ceremony="+testCeremonyID, nil)
		req = withSessionSettings(req)
		rr := httptest.NewRecorder()

		authContext := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID:   testCeremonyID,
			ClientID:     "test-client",
			ResponseMode: "form_post",
			RedirectURI:  "https://example.com/callback",
			State:        "some-state",
		})
		authContext.AuthState = ceremony.AuthStateAuthenticationCompleted
		authContext.UserID = 1
		authContext.Scope = "openid profile"

		sessionIdentifier := "test-session"
		ctx := reqctx.WithSessionIdentifier(req.Context(), sessionIdentifier)
		req = req.WithContext(ctx)

		ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)

		userSession := &record.UserSession{
			ID:       1,
			UserID:   1,
			ACRLevel: record.ACRLevel1,
			AuthTime: time.Now().UTC().Add(-5 * time.Minute),
		}
		database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, sessionIdentifier).Return(userSession, nil)
		database.On("UserSessionLoadUser", mock.Anything, mock.Anything, userSession).Return(nil)

		client := &record.Client{
			ID:                       1,
			ClientIdentifier:         "test-client",
			DefaultACRLevel:          record.ACRLevel1,
			AuthorizationCodeEnabled: true,
		}
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(client, nil)

		userSessionManager.On("HasValidUserSession", userSession, testIdleTimeoutInSeconds, testMaxLifetimeInSeconds, mock.AnythingOfType("*int64")).Return(true)
		userSessionManager.On("BindUserSession", mock.Anything, sessionIdentifier, int64(1),
			boundWith("", record.ACRLevel1), mock.Anything, (*int64)(nil), "").Return(userSession, nil)

		auditLogger.On("Log", mock.Anything, audit.EventBumpedUserSession, mock.Anything).Return()

		user := &record.User{
			ID:      1,
			Enabled: true,
		}
		database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(user, nil)

		permissionChecker.On("FilterOutScopesWhereUserIsNotAuthorized", mock.Anything, "openid profile", user).Return("", nil)

		// The clear succeeds and it is the ordinary refusal that cannot be committed. Before
		// this change the handler carried on into the clear after answering the 500, which is
		// the missing return decision 5 adds; the 500 is asserted Once() so a second one would
		// fail the mock.
		ceremonyStore.On("ClearAuthContext", rr, req, testCeremonyID).Return(nil)

		pageRenderer.On("InternalServerError", rr, req, mock.MatchedBy(func(err error) bool {
			return strings.Contains(err.Error(), "unable to parse template")
		})).Once()

		handler.ServeHTTP(rr, req)

		assert.Empty(t, rr.Result().Header.Get("Location"))

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		userSessionManager.AssertExpectations(t)
		database.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
		permissionChecker.AssertExpectations(t)
	})

	t.Run("Successful flow, new session, consent required", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		userSessionManager := handlersmocks.NewUserSessionManager(t)
		database := datamocks.NewDatabase(t)
		templateFS := fstest.MapFS{}
		auditLogger := handlersmocks.NewAuditLogger(t)
		permissionChecker := handlersmocks.NewPermissionChecker(t)

		handler := buildAuthCompletedGet(authCompletedGetDeps{
			pageRenderer:       pageRenderer,
			ceremonyStore:      ceremonyStore,
			userSessionManager: userSessionManager,
			database:           database,
			templateFS:         templateFS,
			auditLogger:        auditLogger,
			permissionChecker:  permissionChecker,
		})

		req, _ := http.NewRequest("GET", "/auth/completed?ceremony="+testCeremonyID, nil)
		req = withSessionSettings(req)
		rr := httptest.NewRecorder()

		// Positive control for the #129 gate, as in the subtest above.
		pwdAuthTime := time.Now().UTC()
		authContext := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID: testCeremonyID,
			ClientID:   "test-client",
		})
		authContext.AuthState = ceremony.AuthStateAuthenticationCompleted
		authContext.UserID = 1
		authContext.Scope = "openid profile"
		authContext.AuthMethods = "pwd"
		// Nonzero so the StartNewUserSession expectation below pins that the handler
		// forwards THIS value. With 0 the assertion would also pass against a
		// hard-coded zero (#106 decision 11).
		authContext.AuthStateGeneration = 7
		authContext.AuthenticatedAt = &pwdAuthTime
		authContext.Level1VerifiedAt = &pwdAuthTime
		authContext.Level1AuthCompleted = true

		sessionIdentifier := "new-test-session"
		ctx := reqctx.WithSessionIdentifier(req.Context(), sessionIdentifier)
		req = req.WithContext(ctx)

		ceremonyStore.On("GetAuthContext", mock.MatchedBy(func(r *http.Request) bool {
			id, ok := reqctx.SessionIdentifierFrom(r.Context())
			return ok && id == sessionIdentifier
		})).Return(authContext, nil)

		database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, sessionIdentifier).Return(nil, nil)
		database.On("UserSessionLoadUser", mock.Anything, mock.Anything, (*record.UserSession)(nil)).Return(nil)

		client := &record.Client{
			ID:                       1,
			ClientIdentifier:         "test-client",
			ConsentRequired:          true,
			DefaultACRLevel:          record.ACRLevel1,
			AuthorizationCodeEnabled: true,
		}
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(client, nil)

		userSessionManager.On("HasValidUserSession", (*record.UserSession)(nil), testIdleTimeoutInSeconds, testMaxLifetimeInSeconds, mock.AnythingOfType("*int64")).Return(false)

		sessionAuthTime := time.Now().UTC()
		newUserSession := &record.UserSession{
			ID:                1,
			SessionIdentifier: "new-session-of-user-1",
			UserID:            1,
			ACRLevel:          record.ACRLevel1,
			AuthTime:          sessionAuthTime,
		}
		var minted string
		userSessionManager.On("StartNewUserSession", theContextOf(req), int64(1), signedInAs(int64(1), "pwd", record.ACRLevel1, &pwdAuthTime), int64(7), (*int64)(nil), aNewDeviceOf(req, &minted), "", (*record.UserSession)(nil), testSessionSettings).Return(newUserSession, nil, nil)
		expectNewSessionBound(ceremonyStore, rr, req, 1, "new-session-of-user-1")

		auditLogger.On("Log", mock.Anything, audit.EventStartedNewUserSession, mock.Anything).Return()

		user := &record.User{
			ID:                  1,
			Enabled:             true,
			AuthStateGeneration: 7,
		}
		database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(user, nil)
		database.On("GetUserPermissionScopes", mock.Anything, mock.Anything, int64(1)).Return(nil, nil).Once()

		permissionChecker.On("FilterOutScopesWhereUserIsNotAuthorized", mock.Anything, "openid profile", user).Return("openid profile", nil)

		ceremonyStore.On("SaveAuthContext", rr, req, mock.MatchedBy(func(ac *ceremony.AuthContext) bool {
			return ac.AuthState == ceremony.AuthStateRequiresConsent &&
				ac.AuthenticatedAt != nil && ac.AuthenticatedAt.Equal(sessionAuthTime)
		})).Return(nil)

		expectCeremonyConfirmed(ceremonyStore, rr, req)

		handler.ServeHTTP(rr, req)

		assert.Equal(t, minted, deviceCookieOf(t, rr).Value, "the device cookie holds the identifier the session was recorded with")

		assert.Equal(t, http.StatusFound, rr.Code)
		assert.Equal(t, testBaseURL+"/auth/consent?ceremony="+testCeremonyID, rr.Header().Get("Location"))

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		userSessionManager.AssertExpectations(t)
		database.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
		permissionChecker.AssertExpectations(t)
	})

	t.Run("Successful flow, new session, offline_access scope requires consent", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		userSessionManager := handlersmocks.NewUserSessionManager(t)
		database := datamocks.NewDatabase(t)
		templateFS := fstest.MapFS{}
		auditLogger := handlersmocks.NewAuditLogger(t)
		permissionChecker := handlersmocks.NewPermissionChecker(t)

		handler := buildAuthCompletedGet(authCompletedGetDeps{
			pageRenderer:       pageRenderer,
			ceremonyStore:      ceremonyStore,
			userSessionManager: userSessionManager,
			database:           database,
			templateFS:         templateFS,
			auditLogger:        auditLogger,
			permissionChecker:  permissionChecker,
		})

		req, _ := http.NewRequest("GET", "/auth/completed?ceremony="+testCeremonyID, nil)
		req = withSessionSettings(req)
		rr := httptest.NewRecorder()

		// Positive control for the #129 gate, as in the two subtests above.
		pwdAuthTime := time.Now().UTC()
		authContext := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID: testCeremonyID,
			ClientID:   "test-client",
		})
		authContext.AuthState = ceremony.AuthStateAuthenticationCompleted
		authContext.UserID = 1
		authContext.Scope = "openid profile offline_access"
		authContext.AuthMethods = "pwd"
		// Nonzero for the same reason as the other cases: it pins that the handler
		// forwards this value rather than a hard-coded zero (#106).
		authContext.AuthStateGeneration = 7
		authContext.AuthenticatedAt = &pwdAuthTime
		authContext.Level1VerifiedAt = &pwdAuthTime
		authContext.Level1AuthCompleted = true

		sessionIdentifier := "new-test-session"
		ctx := reqctx.WithSessionIdentifier(req.Context(), sessionIdentifier)
		req = req.WithContext(ctx)

		ceremonyStore.On("GetAuthContext", mock.MatchedBy(func(r *http.Request) bool {
			id, ok := reqctx.SessionIdentifierFrom(r.Context())
			return ok && id == sessionIdentifier
		})).Return(authContext, nil)

		database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, sessionIdentifier).Return(nil, nil)
		database.On("UserSessionLoadUser", mock.Anything, mock.Anything, (*record.UserSession)(nil)).Return(nil)

		client := &record.Client{
			ID:                       1,
			ClientIdentifier:         "test-client",
			ConsentRequired:          false, // Note: This is false, but consent should still be required due to offline_access
			DefaultACRLevel:          record.ACRLevel1,
			AuthorizationCodeEnabled: true,
		}
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(client, nil)

		userSessionManager.On("HasValidUserSession", (*record.UserSession)(nil), testIdleTimeoutInSeconds, testMaxLifetimeInSeconds, mock.AnythingOfType("*int64")).Return(false)

		sessionAuthTime := time.Now().UTC()
		newUserSession := &record.UserSession{
			ID:                1,
			SessionIdentifier: "new-session-of-user-1",
			UserID:            1,
			ACRLevel:          record.ACRLevel1,
			AuthTime:          sessionAuthTime,
		}
		var minted string
		userSessionManager.On("StartNewUserSession", theContextOf(req), int64(1), signedInAs(int64(1), "pwd", record.ACRLevel1, &pwdAuthTime), int64(7), (*int64)(nil), aNewDeviceOf(req, &minted), "", (*record.UserSession)(nil), testSessionSettings).Return(newUserSession, nil, nil)
		expectNewSessionBound(ceremonyStore, rr, req, 1, "new-session-of-user-1")

		auditLogger.On("Log", mock.Anything, audit.EventStartedNewUserSession, mock.Anything).Return()

		user := &record.User{
			ID:                  1,
			Enabled:             true,
			AuthStateGeneration: 7,
		}
		database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(user, nil)
		database.On("GetUserPermissionScopes", mock.Anything, mock.Anything, int64(1)).Return(nil, nil).Once()

		permissionChecker.On("FilterOutScopesWhereUserIsNotAuthorized", mock.Anything, "openid profile offline_access", user).Return("openid profile offline_access", nil)

		ceremonyStore.On("SaveAuthContext", rr, req, mock.MatchedBy(func(ac *ceremony.AuthContext) bool {
			return ac.AuthState == ceremony.AuthStateRequiresConsent &&
				ac.AuthenticatedAt != nil && ac.AuthenticatedAt.Equal(sessionAuthTime)
		})).Return(nil)

		expectCeremonyConfirmed(ceremonyStore, rr, req)

		handler.ServeHTTP(rr, req)

		assert.Equal(t, minted, deviceCookieOf(t, rr).Value, "the device cookie holds the identifier the session was recorded with")

		assert.Equal(t, http.StatusFound, rr.Code)
		assert.Equal(t, testBaseURL+"/auth/consent?ceremony="+testCeremonyID, rr.Header().Get("Location"))

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		userSessionManager.AssertExpectations(t)
		database.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
		permissionChecker.AssertExpectations(t)
	})

	// #129 decisions 6 and 15. The two subtests below are the gate on the else branch; the
	// three "new session" subtests above are its positive control, since they now differ
	// from these only in carrying Level1AuthCompleted. That pairing is what pins the
	// predicate as "this ceremony did level 1" rather than "no valid session", which is the
	// shape TestSessionDeletedDuringAuthFlow_LoginSucceeds (#46) legitimately has.
	//
	// The second subtest is decision 15's: it carries a non-nil AuthenticatedAt written by
	// the OTP handler, so it is the row that fails against a gate reading
	// userReallyAuthenticated. That discriminator is still read on the valid-session branch,
	// and the zero-AuthenticatedAt subtest above is what covers its !IsZero() term.
	//
	// StartNewUserSession is deliberately not stubbed on the strict mock, so reaching it
	// fails the case on its own rather than through an assertion that could be deleted.
	t.Run("No valid session and this ceremony did not authenticate, restarts level 1", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		userSessionManager := handlersmocks.NewUserSessionManager(t)
		database := datamocks.NewDatabase(t)
		templateFS := fstest.MapFS{}
		auditLogger := handlersmocks.NewAuditLogger(t)
		permissionChecker := handlersmocks.NewPermissionChecker(t)

		handler := buildAuthCompletedGet(authCompletedGetDeps{
			pageRenderer:       pageRenderer,
			ceremonyStore:      ceremonyStore,
			userSessionManager: userSessionManager,
			database:           database,
			templateFS:         templateFS,
			auditLogger:        auditLogger,
			permissionChecker:  permissionChecker,
		})

		req, _ := http.NewRequest("GET", "/auth/completed?ceremony="+testCeremonyID, nil)
		req = withSessionSettings(req)
		rr := httptest.NewRecorder()

		// An SSO ceremony: handler_authorize copied the session's user, methods and
		// generation onto the context and never reached the password handler, so both
		// AuthenticatedAt and Level1AuthCompleted are unset. The session was then ended
		// mid-flight.
		authContext := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID: testCeremonyID,
			ClientID:   "test-client",
		})
		authContext.AuthState = ceremony.AuthStateAuthenticationCompleted
		authContext.UserID = 1
		authContext.Scope = "openid profile"
		authContext.AuthMethods = "pwd"
		authContext.AuthStateGeneration = 7
		authContext.Level1AuthCompleted = false

		sessionIdentifier := "terminated-session"
		ctx := reqctx.WithSessionIdentifier(req.Context(), sessionIdentifier)
		req = req.WithContext(ctx)

		ceremonyStore.On("GetAuthContext", mock.MatchedBy(func(r *http.Request) bool {
			id, ok := reqctx.SessionIdentifierFrom(r.Context())
			return ok && id == sessionIdentifier
		})).Return(authContext, nil)

		// The session is gone, which is what "ended mid-flight" looks like from here.
		database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, sessionIdentifier).Return(nil, nil)
		database.On("UserSessionLoadUser", mock.Anything, mock.Anything, (*record.UserSession)(nil)).Return(nil)

		client := &record.Client{
			ID:                       1,
			ClientIdentifier:         "test-client",
			ConsentRequired:          false,
			DefaultACRLevel:          record.ACRLevel1,
			AuthorizationCodeEnabled: true,
		}
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(client, nil)

		userSessionManager.On("HasValidUserSession", (*record.UserSession)(nil), testIdleTimeoutInSeconds, testMaxLifetimeInSeconds, mock.AnythingOfType("*int64")).Return(false)

		ceremonyStore.On("SaveAuthContext", rr, req, mock.MatchedBy(func(ac *ceremony.AuthContext) bool {
			return ac.AuthState == ceremony.AuthStateRequiresLevel1
		})).Return(nil)

		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusFound, rr.Code)
		assert.Equal(t, testBaseURL+"/auth/level1?ceremony="+testCeremonyID, rr.Header().Get("Location"))

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		userSessionManager.AssertExpectations(t)
		database.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
		permissionChecker.AssertExpectations(t)
	})

	t.Run("No valid session and only OTP authenticated this ceremony, restarts level 1", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		userSessionManager := handlersmocks.NewUserSessionManager(t)
		database := datamocks.NewDatabase(t)
		templateFS := fstest.MapFS{}
		auditLogger := handlersmocks.NewAuditLogger(t)
		permissionChecker := handlersmocks.NewPermissionChecker(t)

		handler := buildAuthCompletedGet(authCompletedGetDeps{
			pageRenderer:       pageRenderer,
			ceremonyStore:      ceremonyStore,
			userSessionManager: userSessionManager,
			database:           database,
			templateFS:         templateFS,
			auditLogger:        auditLogger,
			permissionChecker:  permissionChecker,
		})

		req, _ := http.NewRequest("GET", "/auth/completed?ceremony="+testCeremonyID, nil)
		req = withSessionSettings(req)
		rr := httptest.NewRecorder()

		// Decision 15's ceremony. An SSO reuse stepped up to level 2, so AuthMethods came
		// off the reused session and handler_auth_otp set AuthenticatedAt on a successful
		// code, but no password was ever entered, so Level1AuthCompleted stays false. A gate
		// reading userReallyAuthenticated recreates the session here; this gate must not.
		otpAuthTime := time.Now().UTC()
		authContext := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID: testCeremonyID,
			ClientID:   "test-client",
		})
		authContext.AuthState = ceremony.AuthStateAuthenticationCompleted
		authContext.UserID = 1
		authContext.Scope = "openid profile"
		authContext.AuthMethods = "pwd otp"
		authContext.AuthStateGeneration = 7
		authContext.AuthenticatedAt = &otpAuthTime
		authContext.Level1AuthCompleted = false

		sessionIdentifier := "terminated-session"
		ctx := reqctx.WithSessionIdentifier(req.Context(), sessionIdentifier)
		req = req.WithContext(ctx)

		ceremonyStore.On("GetAuthContext", mock.MatchedBy(func(r *http.Request) bool {
			id, ok := reqctx.SessionIdentifierFrom(r.Context())
			return ok && id == sessionIdentifier
		})).Return(authContext, nil)

		database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, sessionIdentifier).Return(nil, nil)
		database.On("UserSessionLoadUser", mock.Anything, mock.Anything, (*record.UserSession)(nil)).Return(nil)

		client := &record.Client{
			ID:                       1,
			ClientIdentifier:         "test-client",
			ConsentRequired:          false,
			DefaultACRLevel:          record.ACRLevel1,
			AuthorizationCodeEnabled: true,
		}
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(client, nil)

		userSessionManager.On("HasValidUserSession", (*record.UserSession)(nil), testIdleTimeoutInSeconds, testMaxLifetimeInSeconds, mock.AnythingOfType("*int64")).Return(false)

		ceremonyStore.On("SaveAuthContext", rr, req, mock.MatchedBy(func(ac *ceremony.AuthContext) bool {
			return ac.AuthState == ceremony.AuthStateRequiresLevel1
		})).Return(nil)

		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusFound, rr.Code)
		assert.Equal(t, testBaseURL+"/auth/level1?ceremony="+testCeremonyID, rr.Header().Get("Location"))

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		userSessionManager.AssertExpectations(t)
		database.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
		permissionChecker.AssertExpectations(t)
	})
}

// Each write of the reuse arm, failing: the answer is the 500 with that write's error, and nothing
// after it runs, so neither the bump's audit event nor the ceremony's next state is written for a
// binding that did not complete. The ceremony takes every step of the arm (the staleness check
// before the rotation, the rotation, and the bind carrying AuthTime and the captured OTP config
// generation to promote inside its transaction), so each case fails one step and stubs the ones
// before it (#437, #538, #1172 decision 7).
func TestHandleAuthCompletedGet_ReuseArmFailures(t *testing.T) {
	const (
		precheck = iota
		regenerate
		bind
	)

	testCases := []struct {
		name     string
		failedAt int
	}{
		{name: "the staleness check before the rotation fails", failedAt: precheck},
		{name: "the identifier rotation fails before the bind", failedAt: regenerate},
		{name: "the bind with promotion fails", failedAt: bind},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			pageRenderer := handlersmocks.NewPageRenderer(t)
			ceremonyStore := handlersmocks.NewCeremonyStore(t)
			userSessionManager := handlersmocks.NewUserSessionManager(t)
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			permissionChecker := handlersmocks.NewPermissionChecker(t)

			handler := buildAuthCompletedGet(authCompletedGetDeps{
				pageRenderer:       pageRenderer,
				ceremonyStore:      ceremonyStore,
				userSessionManager: userSessionManager,
				database:           database,
				templateFS:         fstest.MapFS{},
				auditLogger:        auditLogger,
				permissionChecker:  permissionChecker,
			})

			req, _ := http.NewRequest("GET", "/auth/completed?ceremony="+testCeremonyID, nil)
			req = withSessionSettings(req)
			sessionIdentifier := "test-session"
			req = req.WithContext(reqctx.WithSessionIdentifier(req.Context(), sessionIdentifier))
			rr := httptest.NewRecorder()

			captured := int64(4)
			authenticatedAt := time.Now().UTC().Add(-time.Minute)
			authContext := ceremony.NewAuthContext(ceremony.Request{
				CeremonyID: testCeremonyID,
				ClientID:   "test-client",
			})
			authContext.AuthState = ceremony.AuthStateAuthenticationCompleted
			authContext.UserID = 1
			authContext.Scope = "openid"
			authContext.AuthMethods = "pwd otp"
			authContext.AuthenticatedAt = &authenticatedAt
			authContext.Level2Generation = &captured
			authContext.Level2EvidenceGeneration = &captured
			ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)

			userSession := &record.UserSession{ID: 9, UserID: 1, ACRLevel: record.ACRLevel1, AuthMethods: "pwd"}
			database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, sessionIdentifier).Return(userSession, nil)
			database.On("UserSessionLoadUser", mock.Anything, mock.Anything, userSession).Return(nil)
			client := &record.Client{ID: 1, ClientIdentifier: "test-client", DefaultACRLevel: record.ACRLevel2Optional}
			database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(client, nil)
			userSessionManager.On("HasValidUserSession", userSession, testIdleTimeoutInSeconds, testMaxLifetimeInSeconds,
				mock.AnythingOfType("*int64")).Return(true)
			database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).
				Return(&record.User{ID: 1, Enabled: true, OTPEnabled: true, Level2Generation: 4}, nil).Once()

			failure := errors.New("write failed")
			errAt := func(step int) error {
				if step == tc.failedAt {
					return failure
				}
				return nil
			}

			// The check is handed the authentication the bind would be, and finds nothing newer.
			userSessionManager.On("AuthenticationIsStale", mock.Anything, sessionIdentifier,
				boundWith("pwd otp", record.ACRLevel2Optional)).Return(false, errAt(precheck)).Once()
			if tc.failedAt > precheck {
				ceremonyStore.On("RegenerateSession", rr, req, testCeremonyID, int64(1)).Return(errAt(regenerate)).Once()
			}
			if tc.failedAt > regenerate {
				bindErr := errAt(bind)
				var bound *record.UserSession
				if bindErr == nil {
					bound = userSession
				}
				userSessionManager.On("BindUserSession", mock.Anything, sessionIdentifier, int64(1),
					boundWith("pwd otp", record.ACRLevel2Optional), false, &captured, "").Return(bound, bindErr).Once()
			}
			pageRenderer.On("InternalServerError", rr, req, failure).Return().Once()

			handler.ServeHTTP(rr, req)

			auditLogger.AssertNotCalled(t, "Log", mock.Anything, audit.EventBumpedUserSession, mock.Anything)
			ceremonyStore.AssertNotCalled(t, "SaveAuthContext", mock.Anything, mock.Anything, mock.Anything)
			permissionChecker.AssertNotCalled(t, "FilterOutScopesWhereUserIsNotAuthorized", mock.Anything, mock.Anything, mock.Anything)
			if tc.failedAt < regenerate {
				ceremonyStore.AssertNotCalled(t, "RegenerateSession", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
			}
			if tc.failedAt < bind {
				userSessionManager.AssertNotCalled(t, "BindUserSession", mock.Anything, mock.Anything, mock.Anything,
					mock.Anything, mock.Anything, mock.Anything, mock.Anything)
			}
			database.AssertNotCalled(t, "PromoteUserSessionLevel2Generation", mock.Anything, mock.Anything,
				mock.Anything, mock.Anything)
		})
	}
}

// /auth/completed decides on the user before either arm binds a session (#522 decision 6). A
// disabled user is answered access_denied, a user who is not the id_token_hint's login_required
// (#535), and a user whose authentication generation has moved on since the ceremony authenticated
// is restarted at level 1, and on every arm nothing is written first: no rotation, no bump, no new
// session and no audit record of one. Nor is a foreign session terminated, except for the hint's
// refusal, where the browser changed hands all the same and the other user's session is ended as
// the create arm would end it (#133). Each strict mock fails the case on any write it was not told
// to expect.
func TestHandleAuthCompletedGet_DecidesOnTheUserBeforeBinding(t *testing.T) {
	const ceremonyGeneration = int64(7)
	// claimGeneration is the otp_config_generation of the authenticator a ceremony's code came from.
	const claimGeneration = int64(2)

	arms := []struct {
		name string
		// session is the session the browser arrives with, nil for none.
		session *record.UserSession
		valid   bool
		// level1Completed is set on the arms that create, which the create gate requires.
		level1Completed bool
		// endsForeignSession is set on the arm whose session is another user's.
		endsForeignSession bool
	}{
		{
			name:    "reuse arm",
			session: &record.UserSession{ID: 9, UserID: 1, ACRLevel: record.ACRLevel1, AuthMethods: "pwd"},
			valid:   true,
		},
		{
			name:            "create arm",
			level1Completed: true,
		},
		{
			name: "create arm with another user's session to end",
			session: &record.UserSession{ID: 9, UserID: 2, SessionIdentifier: "test-session", ACRLevel: record.ACRLevel1,
				AuthMethods: "pwd"},
			valid:              true,
			level1Completed:    true,
			endsForeignSession: true,
		},
		{
			// The user's own session, not reusable (max_age, say), takes the create arm with a session
			// in hand, which a refusal leaves as it is: only another user's session is ended (#133).
			// The identifier lets a wrong termination reach the strict database mock.
			name: "create arm with the user's own session no longer reusable",
			session: &record.UserSession{ID: 9, UserID: 1, SessionIdentifier: "test-session", ACRLevel: record.ACRLevel1,
				AuthMethods: "pwd"},
			valid:           false,
			level1Completed: true,
		},
	}

	users := []struct {
		name string
		user *record.User
		// methods is the ceremony's, "pwd" when empty.
		methods string
		// hint is the id_token_hint's subject, none when empty; clearErr is what clearing the
		// ceremony answers.
		hint     string
		clearErr error
	}{
		{name: "a disabled user", user: &record.User{ID: 1, Enabled: false, AuthStateGeneration: ceremonyGeneration}},
		{name: "a disabled user whose generation also moved on",
			user: &record.User{ID: 1, Enabled: false, AuthStateGeneration: ceremonyGeneration + 1}},
		{name: "a moved-on generation", user: &record.User{ID: 1, Enabled: true, AuthStateGeneration: ceremonyGeneration + 1}},
		// The ceremony names a code and the user's authenticator was removed while it was in
		// flight: binding would put otp back on the session the removal lowered (#542 decision 1).
		{name: "an authenticator removed since the ceremony named its code",
			user: &record.User{ID: 1, Enabled: true, AuthStateGeneration: ceremonyGeneration}, methods: "pwd otp"},
		// Removed and another set up: the code still came from the one removed (#542 review).
		{name: "an authenticator replaced since the ceremony named its code",
			user: &record.User{ID: 1, Enabled: true, AuthStateGeneration: ceremonyGeneration, OTPEnabled: true,
				Level2Generation: claimGeneration + 2}, methods: "pwd otp"},
		{name: "a missing user"},
		{name: "a user who is not the id_token_hint's",
			user: &record.User{ID: 1, Subject: "someone-else", Enabled: true, AuthStateGeneration: ceremonyGeneration},
			hint: "the-hint"},
		// A clear the store fails answers server_error in place of login_required, and one finding
		// the ceremony replaced the "no longer active" page, with nothing to the client (#141, #579).
		{name: "a user who is not the id_token_hint's, and a failing clear",
			user: &record.User{ID: 1, Subject: "someone-else", Enabled: true, AuthStateGeneration: ceremonyGeneration},
			hint: "the-hint", clearErr: errors.New("the session store is unreachable")},
		{name: "a user who is not the id_token_hint's, and a clear finding the ceremony replaced",
			user: &record.User{ID: 1, Subject: "someone-else", Enabled: true, AuthStateGeneration: ceremonyGeneration},
			hint: "the-hint", clearErr: ceremony.ErrCeremonyReplaced},
	}

	for _, arm := range arms {
		for _, u := range users {
			t.Run(arm.name+", "+u.name, func(t *testing.T) {
				pageRenderer := handlersmocks.NewPageRenderer(t)
				ceremonyStore := handlersmocks.NewCeremonyStore(t)
				userSessionManager := handlersmocks.NewUserSessionManager(t)
				database := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)
				permissionChecker := handlersmocks.NewPermissionChecker(t)

				handler := buildAuthCompletedGet(authCompletedGetDeps{
					pageRenderer:       pageRenderer,
					ceremonyStore:      ceremonyStore,
					userSessionManager: userSessionManager,
					database:           database,
					templateFS:         fstest.MapFS{},
					auditLogger:        auditLogger,
					permissionChecker:  permissionChecker,
				})

				req, _ := http.NewRequest("GET", "/auth/completed?ceremony="+testCeremonyID, nil)
				req = withSessionSettings(req)
				sessionIdentifier := "test-session"
				req = req.WithContext(reqctx.WithSessionIdentifier(req.Context(), sessionIdentifier))
				rr := httptest.NewRecorder()

				authenticatedAt := time.Now().UTC().Add(-time.Minute)
				authContext := ceremony.NewAuthContext(ceremony.Request{
					CeremonyID:     testCeremonyID,
					ClientID:       "test-client",
					RequestedScope: "openid profile",
					ResponseMode:   "query",
					RedirectURI:    "https://example.com/callback",
					State:          "some-state",
					IDTokenHintSub: u.hint,
				})
				authContext.AuthState = ceremony.AuthStateAuthenticationCompleted
				authContext.UserID = 1
				authContext.Scope = "openid"
				authContext.AuthMethods = cmp.Or(u.methods, "pwd")
				authContext.AuthStateGeneration = ceremonyGeneration
				authContext.AuthenticatedAt = &authenticatedAt
				authContext.Level1VerifiedAt = &authenticatedAt
				authContext.Level1AuthCompleted = arm.level1Completed
				authContext.Level2EvidenceGeneration = func() *int64 { g := claimGeneration; return &g }()
				ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)

				database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, sessionIdentifier).Return(arm.session, nil)
				database.On("UserSessionLoadUser", mock.Anything, mock.Anything, arm.session).Return(nil)
				client := &record.Client{ID: 1, ClientIdentifier: "test-client", DefaultACRLevel: record.ACRLevel1,
					AuthorizationCodeEnabled: true}
				database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(client, nil)
				userSessionManager.On("HasValidUserSession", arm.session, testIdleTimeoutInSeconds, testMaxLifetimeInSeconds,
					mock.AnythingOfType("*int64")).Return(arm.valid)
				database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(u.user, nil)

				switch {
				case u.user == nil:
					pageRenderer.On("InternalServerError", rr, req, mock.Anything).Return().Once()
				case u.hint != "":
					if arm.endsForeignSession {
						expectForeignSessionEnded(ceremonyStore, database, auditLogger, rr, req, arm.session)
					}
					ceremonyStore.On("ClearAuthContext", rr, req, testCeremonyID).Return(u.clearErr).Once()
					if errors.Is(u.clearErr, ceremony.ErrCeremonyReplaced) {
						expectCeremonyNoLongerActive(t, pageRenderer, rr, req)
					} else {
						stubRegisteredRedirectURI(database, "https://example.com/callback")
					}
				case !u.user.Enabled:
					stubRegisteredRedirectURI(database, "https://example.com/callback")
					auditLogger.On("Log", mock.Anything, audit.EventUserDisabled, map[string]interface{}{
						"user_id": int64(1),
					}).Return().Once()
					ceremonyStore.On("ClearAuthContext", rr, req, testCeremonyID).Return(nil).Once()
				default:
					ceremonyStore.On("SaveAuthContext", rr, req, mock.MatchedBy(func(ac *ceremony.AuthContext) bool {
						// Restart route 1: the request kept, the attempt discarded.
						return ac.AuthState == ceremony.AuthStateRequiresLevel1 && ac.UserID == 0 &&
							ac.AuthMethods == "" && !ac.Level1AuthCompleted && ac.Scope == "openid profile"
					})).Return(nil).Once()
				}

				handler.ServeHTTP(rr, req)

				switch {
				case u.user == nil:
				case errors.Is(u.clearErr, ceremony.ErrCeremonyReplaced):
					assert.Empty(t, rr.Header().Get("Location"))
				case u.hint != "":
					assert.Equal(t, http.StatusFound, rr.Code)
					location, err := rr.Result().Location()
					require.NoError(t, err)
					assert.Equal(t, "https://example.com/callback", location.Scheme+"://"+location.Host+location.Path)
					if u.clearErr != nil {
						assert.Equal(t, "server_error", location.Query().Get("error"))
						assert.Equal(t, "Internal server error", location.Query().Get("error_description"))
					} else {
						assert.Equal(t, "login_required", location.Query().Get("error"))
						assert.Equal(t, "The authenticated user does not match the id_token_hint",
							location.Query().Get("error_description"))
					}
					assert.Equal(t, "some-state", location.Query().Get("state"))
				case !u.user.Enabled:
					assert.Equal(t, http.StatusFound, rr.Code)
					location, err := rr.Result().Location()
					require.NoError(t, err)
					assert.Equal(t, "https://example.com/callback", location.Scheme+"://"+location.Host+location.Path)
					assert.Equal(t, "access_denied", location.Query().Get("error"))
					assert.Equal(t, "The user account is disabled.", location.Query().Get("error_description"))
					assert.Equal(t, "some-state", location.Query().Get("state"))
				default:
					assert.Equal(t, http.StatusFound, rr.Code)
					assert.Equal(t, testBaseURL+"/auth/level1?ceremony="+testCeremonyID, rr.Header().Get("Location"))
				}

				pageRenderer.AssertExpectations(t)
				ceremonyStore.AssertExpectations(t)
				userSessionManager.AssertExpectations(t)
				database.AssertExpectations(t)
				auditLogger.AssertExpectations(t)
				permissionChecker.AssertExpectations(t)
			})
		}
	}
}

// A sign-in refused for the id_token_hint over another user's session ends that session only while
// the browser session still holds the ceremony, as the create arm does (#579 decision 4): a ceremony
// the browser replaced meanwhile ends nothing and answers the "no longer active" page, and a
// confirmation the store cannot answer ends nothing and is a 500. A termination that fails is a 500
// with the ceremony left in place, the fail-closed direction the create arm takes. None answers the
// client, clears the ceremony or starts a session.
func TestHandleAuthCompletedGet_AHintRefusalEndsTheForeignSessionOnlyWhileItHoldsTheCeremony(t *testing.T) {
	for _, tc := range []struct {
		name string
		// confirmErr is what ConfirmCeremony answers; the termination is attempted only after nil.
		confirmErr error
	}{
		{name: "a ceremony the browser session no longer holds", confirmErr: ceremony.ErrCeremonyReplaced},
		{name: "a confirmation the store cannot answer", confirmErr: errors.New("the session store is unreachable")},
		{name: "a termination that fails"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pageRenderer := handlersmocks.NewPageRenderer(t)
			ceremonyStore := handlersmocks.NewCeremonyStore(t)
			userSessionManager := handlersmocks.NewUserSessionManager(t)
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			permissionChecker := handlersmocks.NewPermissionChecker(t)

			handler := buildAuthCompletedGet(authCompletedGetDeps{
				pageRenderer:       pageRenderer,
				ceremonyStore:      ceremonyStore,
				userSessionManager: userSessionManager,
				database:           database,
				templateFS:         fstest.MapFS{},
				auditLogger:        auditLogger,
				permissionChecker:  permissionChecker,
			})

			req, _ := http.NewRequest("GET", "/auth/completed?ceremony="+testCeremonyID, nil)
			req = withSessionSettings(req)
			sessionIdentifier := "test-session"
			req = req.WithContext(reqctx.WithSessionIdentifier(req.Context(), sessionIdentifier))
			rr := httptest.NewRecorder()

			at := time.Now().UTC().Add(-time.Minute)
			authContext := ceremony.NewAuthContext(ceremony.Request{
				CeremonyID:     testCeremonyID,
				ClientID:       "test-client",
				RequestedScope: "openid",
				ResponseMode:   "query",
				RedirectURI:    "https://example.com/callback",
				State:          "some-state",
				IDTokenHintSub: "the-hint",
			})
			authContext.AuthState = ceremony.AuthStateAuthenticationCompleted
			authContext.UserID = 1
			authContext.Scope = "openid"
			authContext.AuthMethods = "pwd"
			authContext.AuthStateGeneration = 7
			authContext.AuthenticatedAt = &at
			authContext.Level1VerifiedAt = &at
			authContext.Level1AuthCompleted = true
			ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)

			foreignSession := &record.UserSession{ID: 9, UserID: 2, SessionIdentifier: sessionIdentifier,
				ACRLevel: record.ACRLevel1, AuthMethods: "pwd"}
			database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, sessionIdentifier).
				Return(foreignSession, nil)
			database.On("UserSessionLoadUser", mock.Anything, mock.Anything, foreignSession).Return(nil)
			client := &record.Client{ID: 1, ClientIdentifier: "test-client", DefaultACRLevel: record.ACRLevel1,
				AuthorizationCodeEnabled: true}
			database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(client, nil)
			userSessionManager.On("HasValidUserSession", foreignSession, testIdleTimeoutInSeconds, testMaxLifetimeInSeconds,
				mock.AnythingOfType("*int64")).Return(true)
			database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).
				Return(&record.User{ID: 1, Subject: "someone-else", Enabled: true, AuthStateGeneration: 7}, nil)

			switch {
			case errors.Is(tc.confirmErr, ceremony.ErrCeremonyReplaced):
				ceremonyStore.On("ConfirmCeremony", rr, req, testCeremonyID).Return(tc.confirmErr).Once()
				expectCeremonyNoLongerActive(t, pageRenderer, rr, req)
			case tc.confirmErr != nil:
				// No transaction is expected, so a termination attempted anyway fails on the strict
				// database mock.
				ceremonyStore.On("ConfirmCeremony", rr, req, testCeremonyID).Return(tc.confirmErr).Once()
				pageRenderer.On("InternalServerError", rr, req, mock.MatchedBy(func(err error) bool {
					return errors.Is(err, tc.confirmErr)
				})).Return().Once()
			default:
				expectCeremonyConfirmed(ceremonyStore, rr, req)
				failure := errors.New("the database is unreachable")
				expectForeignSessionApps(database, &sql.Tx{}, foreignSession)
				datamocks.ExpectRunInTransactionRefused(database, failure)
				pageRenderer.On("InternalServerError", rr, req, mock.MatchedBy(func(err error) bool {
					return errors.Is(err, failure)
				})).Return().Once()
			}

			handler.ServeHTTP(rr, req)

			assert.Empty(t, rr.Header().Get("Location"))
			database.AssertNotCalled(t, "DeleteUserSession", mock.Anything, mock.Anything, mock.Anything)
			ceremonyStore.AssertNotCalled(t, "ClearAuthContext", mock.Anything, mock.Anything, mock.Anything)
			auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
			pageRenderer.AssertExpectations(t)
			ceremonyStore.AssertExpectations(t)
			userSessionManager.AssertExpectations(t)
			database.AssertExpectations(t)
		})
	}
}

// expectForeignSessionApps answers the reads a termination of a live foreign session makes for the
// apps to tell (#784): the previous user's subject, the session's row and its apps, none of which
// has a back-channel logout URI. Maybe, since a foreign session past its lifetime reads none of
// them; which sessions tell their apps is revocation_test.go's and the integration tier's to show.
func expectForeignSessionApps(database *datamocks.Database, tx *sql.Tx, foreignSession *record.UserSession) {
	database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), foreignSession.UserID).
		Return(&record.User{ID: foreignSession.UserID, Subject: "previous-user"}, nil).Maybe()
	database.On("AcquireUserSessionRow", mock.Anything, tx, foreignSession.SessionIdentifier).Return(true, nil).Maybe()
	database.On("GetCommittedUserSessionClients", mock.Anything, tx, foreignSession.ID).
		Return([]record.UserSessionClient{}, nil).Maybe()
}

// expectForeignSessionEnded arms /auth/completed to end the session the browser arrived with,
// another user's, as the create arm ends it: the ceremony confirmed first, then the session deleted
// with its codes and its one refresh token revoked in one transaction, then the handover, the
// deletion and the termination audited (#133, #579 decision 4).
func expectForeignSessionEnded(ceremonyStore *handlersmocks.CeremonyStore, database *datamocks.Database,
	auditLogger *handlersmocks.AuditLogger, rr *httptest.ResponseRecorder, req *http.Request,
	foreignSession *record.UserSession) {

	expectCeremonyConfirmed(ceremonyStore, rr, req)

	tx := &sql.Tx{}
	datamocks.ExpectRunInTransaction(database, tx)
	expectForeignSessionApps(database, tx, foreignSession)
	database.On("DeleteUserSession", mock.Anything, tx, foreignSession.ID).Return(nil).Once()
	database.On("RevokeCodesBySessionIdentifier", mock.Anything, tx, foreignSession.SessionIdentifier).
		Return(int64(1), nil).Once()
	database.On("GetRefreshTokensBySessionIdentifier", mock.Anything, tx, foreignSession.SessionIdentifier).
		Return([]*record.RefreshToken{{ID: 11, RefreshTokenJTI: "rt-of-the-previous-user"}}, nil).Once()
	database.On("UpdateRefreshToken", mock.Anything, tx, mock.MatchedBy(func(rt *record.RefreshToken) bool {
		return rt.RefreshTokenJTI == "rt-of-the-previous-user" && rt.Revoked
	})).Return(nil).Once()

	auditLogger.On("Log", mock.Anything, audit.EventCrossUserSessionReplaced, map[string]interface{}{
		"user_id":                     int64(1),
		"previous_user_id":            foreignSession.UserID,
		"previous_session_identifier": foreignSession.SessionIdentifier,
		"client_id":                   int64(1),
	}).Return().Once()
	auditLogger.On("Log", mock.Anything, audit.EventDeletedUserSession, map[string]interface{}{
		"user_session_id": foreignSession.ID,
		"user_id":         foreignSession.UserID,
		"logged_in_user":  "",
		"reason":          audit.DeletedUserSessionReplacedByOtherUser,
	}).Return().Once()
	auditLogger.On("Log", mock.Anything, audit.EventTerminatedUserSession, map[string]interface{}{
		"user_id":                    foreignSession.UserID,
		"user_session_id":            foreignSession.ID,
		"session_identifier":         foreignSession.SessionIdentifier,
		"logged_in_user":             "",
		"revoked_code_count":         int64(1),
		"revoked_refresh_token_jtis": []string{"rt-of-the-previous-user"},
	}).Return().Once()
}

// signedInAs is what /auth/completed hands the session manager for a sign-in by userID that entered
// a password at at and no code after it, so the password's instant is the credential's.
func signedInAs(userID int64, methods string, acr record.ACRLevel, at *time.Time) interface{} {
	return signedInWith(usersession.Authentication{UserID: userID, AuthMethods: methods, ACRLevel: acr, AuthTime: at,
		Level1AuthTime: at})
}

// signedInWith matches the authentication /auth/completed hands the session manager when it is want.
func signedInWith(want usersession.Authentication) interface{} {
	reg := signinmethods.Default()
	if want.Level2Evidence.Policy == nil {
		defaultPolicy := reg.DefaultPolicy()
		want.Level2Evidence.Policy = &defaultPolicy
	}
	if want.FreshLevel1Method == "" && want.Level1AuthTime != nil {
		want.FreshLevel1Method = signinmethods.IDPassword
	}
	if want.Level2Evidence.Claimed && len(want.Level2Evidence.FreshMethods) == 0 && want.Level1AuthTime != nil {
		want.Level2Evidence.FreshMethods = reg.FreshLevel2Methods("", "", true, want.AuthMethods)
	}
	return mock.MatchedBy(func(a usersession.Authentication) bool {
		return assert.ObjectsAreEqual(want, a)
	})
}

// boundWith matches the authentication /auth/completed binds a reused session with, on its methods
// and level.
func boundWith(methods string, acr record.ACRLevel) interface{} {
	return mock.MatchedBy(func(a usersession.Authentication) bool { return a.AuthMethods == methods && a.ACRLevel == acr })
}

// The session writes ask decideBeforeBinding's question again under the user's row lock, so an
// authenticator removed after it passed refuses there, on either arm: nothing was bound, and the
// ceremony restarts at level 1 as it would have at the check (#542).
func TestHandleAuthCompletedGet_AnAuthenticatorRemovedAtTheWriteRestarts(t *testing.T) {
	for _, create := range []bool{false, true} {
		name := "reuse arm"
		if create {
			name = "create arm"
		}
		t.Run(name, func(t *testing.T) {
			pageRenderer := handlersmocks.NewPageRenderer(t)
			ceremonyStore := handlersmocks.NewCeremonyStore(t)
			userSessionManager := handlersmocks.NewUserSessionManager(t)
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			permissionChecker := handlersmocks.NewPermissionChecker(t)

			handler := buildAuthCompletedGet(authCompletedGetDeps{
				pageRenderer:       pageRenderer,
				ceremonyStore:      ceremonyStore,
				userSessionManager: userSessionManager,
				database:           database,
				templateFS:         fstest.MapFS{},
				auditLogger:        auditLogger,
				permissionChecker:  permissionChecker,
			})

			req, _ := http.NewRequest("GET", "/auth/completed?ceremony="+testCeremonyID, nil)
			req = withSessionSettings(req)
			sessionIdentifier := "test-session"
			req = req.WithContext(reqctx.WithSessionIdentifier(req.Context(), sessionIdentifier))
			rr := httptest.NewRecorder()

			generation := int64(4)
			at := time.Now().UTC().Add(-time.Minute)
			authContext := ceremony.NewAuthContext(ceremony.Request{
				CeremonyID:     testCeremonyID,
				ClientID:       "test-client",
				RequestedScope: "openid",
			})
			authContext.AuthState = ceremony.AuthStateAuthenticationCompleted
			authContext.UserID = 1
			authContext.Scope = "openid"
			authContext.AuthMethods = "pwd otp"
			authContext.AuthenticatedAt = &at
			authContext.Level1VerifiedAt = &at
			authContext.Level1AuthCompleted = create
			authContext.Level2Generation = &generation
			authContext.Level2EvidenceGeneration = &generation
			ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)

			var session *record.UserSession
			if !create {
				session = &record.UserSession{ID: 9, UserID: 1, ACRLevel: record.ACRLevel2Mandatory, AuthMethods: "pwd otp",
					Level2Generation: generation}
			}
			database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, sessionIdentifier).Return(session, nil)
			database.On("UserSessionLoadUser", mock.Anything, mock.Anything, session).Return(nil)
			client := &record.Client{ID: 1, ClientIdentifier: "test-client", DefaultACRLevel: record.ACRLevel2Mandatory}
			database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(client, nil)
			userSessionManager.On("HasValidUserSession", session, testIdleTimeoutInSeconds, testMaxLifetimeInSeconds,
				mock.AnythingOfType("*int64")).Return(!create)
			// The check before binding still sees the authenticator the code came from.
			database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).
				Return(&record.User{ID: 1, Enabled: true, OTPEnabled: true, Level2Generation: generation}, nil).Once()

			removed := errs.WithStack(signinmethods.ErrLevel2EvidenceStale)
			claimed := mock.MatchedBy(func(a usersession.Authentication) bool {
				return a.Level2Evidence.Claimed && a.Level2Evidence.Generation != nil && *a.Level2Evidence.Generation == generation
			})
			if create {
				expectCeremonyConfirmed(ceremonyStore, rr, req)
				database.On("GetUserPermissionScopes", mock.Anything, mock.Anything, int64(1)).Return(nil, nil).Once()
				var minted string
				userSessionManager.On("StartNewUserSession", theContextOf(req), int64(1), claimed, int64(0), &generation, aNewDeviceOf(req, &minted), "",
					(*record.UserSession)(nil), testSessionSettings).Return(nil, nil, removed).Once()
			} else {
				userSessionManager.On("BindUserSession", mock.Anything, sessionIdentifier, int64(1), claimed, false, &generation, "").
					Return(nil, removed).Once()
			}
			ceremonyStore.On("SaveAuthContext", rr, req, mock.MatchedBy(func(ac *ceremony.AuthContext) bool {
				return ac.AuthState == ceremony.AuthStateRequiresLevel1 && ac.AuthMethods == "" && ac.Level2EvidenceGeneration == nil
			})).Return(nil).Once()

			handler.ServeHTTP(rr, req)

			noDeviceCookieIn(t, rr)

			require.Equal(t, http.StatusFound, rr.Code)
			assertStepLocation(t, rr.Header().Get("Location"), "/auth/level1")
			auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
			database.AssertNotCalled(t, "PromoteUserSessionLevel2Generation", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
			pageRenderer.AssertNotCalled(t, "InternalServerError", mock.Anything, mock.Anything, mock.Anything)
			permissionChecker.AssertNotCalled(t, "FilterOutScopesWhereUserIsNotAuthorized", mock.Anything, mock.Anything, mock.Anything)
		})
	}
}

// The reuse arm's other refusal at the write: a bind that found a newer authentication already on the
// session (#538) is answered with the "no longer active" page, and the auth context is not saved,
// because the newer sign-in's own /auth/authorize replaced this ceremony first. It is not restarted:
// the session is valid and this user's, and a restart would ask an SSO ceremony for a password.
// Only BindUserSession returns ErrStaleAuthentication, so this is the reuse arm alone.
//
// Each case also pins what the bind is handed, because the rule can only refuse what it is given:
// an SSO ceremony hands over the instant it adopted the session at and none of its own, and a
// ceremony that authenticated afresh hands over its credential's instant and no adopted one.
func TestHandleAuthCompletedGet_AStaleBindAtTheWriteIsAnsweredAsReplaced(t *testing.T) {
	adopted := time.Date(2026, 10, 10, 8, 0, 0, 0, time.UTC)
	entered := time.Now().UTC().Add(-time.Minute)
	generation := int64(4)

	for _, tc := range []struct {
		name      string
		configure func(*ceremony.AuthContext)
		replace   bool
		handed    func(usersession.Authentication) bool
	}{
		{
			name: "an SSO ceremony hands over the instant it adopted",
			configure: func(ac *ceremony.AuthContext) {
				ac.AuthMethods = "pwd otp"
				ac.AdoptedSessionAuthTime = &adopted
				ac.Level2EvidenceGeneration = &generation
			},
			replace: false,
			handed: func(a usersession.Authentication) bool {
				return a.AdoptedAuthTime != nil && a.AdoptedAuthTime.Equal(adopted) && a.AuthTime == nil
			},
		},
		{
			name: "a ceremony that authenticated afresh hands over its credential's instant",
			configure: func(ac *ceremony.AuthContext) {
				ac.AuthMethods = "pwd"
				ac.AuthenticatedAt = &entered
				ac.Level1VerifiedAt = &entered
				ac.Level1AuthCompleted = true
			},
			replace: true,
			handed: func(a usersession.Authentication) bool {
				return a.AuthTime != nil && a.AuthTime.Equal(entered) && a.AdoptedAuthTime == nil
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pageRenderer := handlersmocks.NewPageRenderer(t)
			ceremonyStore := handlersmocks.NewCeremonyStore(t)
			userSessionManager := handlersmocks.NewUserSessionManager(t)
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			permissionChecker := handlersmocks.NewPermissionChecker(t)

			handler := buildAuthCompletedGet(authCompletedGetDeps{
				pageRenderer:       pageRenderer,
				ceremonyStore:      ceremonyStore,
				userSessionManager: userSessionManager,
				database:           database,
				templateFS:         fstest.MapFS{},
				auditLogger:        auditLogger,
				permissionChecker:  permissionChecker,
			})

			req, _ := http.NewRequest("GET", "/auth/completed?ceremony="+testCeremonyID, nil)
			req = withSessionSettings(req)
			sessionIdentifier := "test-session"
			req = req.WithContext(reqctx.WithSessionIdentifier(req.Context(), sessionIdentifier))
			rr := httptest.NewRecorder()

			authContext := ceremony.NewAuthContext(ceremony.Request{
				CeremonyID:     testCeremonyID,
				ClientID:       "test-client",
				RequestedScope: "openid",
			})
			authContext.AuthState = ceremony.AuthStateAuthenticationCompleted
			authContext.UserID = 1
			authContext.Scope = "openid"
			tc.configure(authContext)
			ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)

			// A level 3 session holding pwd otp, at a level 1 client, so neither case raises a
			// privilege and the identifier is not rotated before the bind.
			session := &record.UserSession{ID: 9, UserID: 1, ACRLevel: record.ACRLevel2Mandatory, AuthMethods: "pwd otp",
				Level2Generation: generation}
			database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, sessionIdentifier).Return(session, nil)
			database.On("UserSessionLoadUser", mock.Anything, mock.Anything, session).Return(nil)
			client := &record.Client{ID: 1, ClientIdentifier: "test-client", DefaultACRLevel: record.ACRLevel1}
			database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(client, nil)
			userSessionManager.On("HasValidUserSession", session, testIdleTimeoutInSeconds, testMaxLifetimeInSeconds,
				mock.AnythingOfType("*int64")).Return(true)
			database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).
				Return(&record.User{ID: 1, Enabled: true, OTPEnabled: true, Level2Generation: generation}, nil).Once()
			if tc.replace {
				database.On("GetUserPermissionScopes", mock.Anything, mock.Anything, int64(1)).Return(nil, nil).Once()
			}

			userSessionManager.On("BindUserSession", mock.Anything, sessionIdentifier, int64(1),
				mock.MatchedBy(tc.handed), tc.replace, (*int64)(nil), "").
				Return(nil, errs.WithStack(usersession.ErrStaleAuthentication)).Once()
			expectCeremonyNoLongerActive(t, pageRenderer, rr, req)

			handler.ServeHTTP(rr, req)

			// The newer ceremony's auth context, stored in this browser's session, is left as it is.
			ceremonyStore.AssertNotCalled(t, "SaveAuthContext", mock.Anything, mock.Anything, mock.Anything)
			ceremonyStore.AssertNotCalled(t, "RegenerateSession", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
			auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
			database.AssertNotCalled(t, "PromoteUserSessionLevel2Generation", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
			pageRenderer.AssertNotCalled(t, "InternalServerError", mock.Anything, mock.Anything, mock.Anything)
			permissionChecker.AssertNotCalled(t, "FilterOutScopesWhereUserIsNotAuthorized", mock.Anything, mock.Anything, mock.Anything)
		})
	}
}

// A session that ended after /auth/completed read it, by a sign-out in another tab or a newer sign-in
// that removed it, is found gone by the bind, which is no fault. A ceremony that only adopted the
// session has nothing left to stand on and restarts at level 1. One whose user has just authenticated
// binds a session of its own, rather than asking for the same password again.
func TestHandleAuthCompletedGet_ASessionEndedBeforeTheBindIsNoFault(t *testing.T) {
	adopted := time.Date(2026, 10, 10, 8, 0, 0, 0, time.UTC)
	entered := time.Now().UTC().Add(-time.Minute)

	for _, fresh := range []bool{false, true} {
		name := "an adopted session restarts at level 1"
		if fresh {
			name = "a user who has just authenticated gets a session of their own"
		}
		t.Run(name, func(t *testing.T) {
			pageRenderer := handlersmocks.NewPageRenderer(t)
			ceremonyStore := handlersmocks.NewCeremonyStore(t)
			userSessionManager := handlersmocks.NewUserSessionManager(t)
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			permissionChecker := handlersmocks.NewPermissionChecker(t)

			handler := buildAuthCompletedGet(authCompletedGetDeps{
				pageRenderer:       pageRenderer,
				ceremonyStore:      ceremonyStore,
				userSessionManager: userSessionManager,
				database:           database,
				templateFS:         fstest.MapFS{},
				auditLogger:        auditLogger,
				permissionChecker:  permissionChecker,
			})

			req, _ := http.NewRequest("GET", "/auth/completed?ceremony="+testCeremonyID, nil)
			req = withSessionSettings(req)
			req = req.WithContext(reqctx.WithSessionIdentifier(req.Context(), "test-session"))
			rr := httptest.NewRecorder()

			authContext := ceremony.NewAuthContext(ceremony.Request{
				CeremonyID:     testCeremonyID,
				ClientID:       "test-client",
				RequestedScope: "openid",
			})
			authContext.AuthState = ceremony.AuthStateAuthenticationCompleted
			authContext.UserID = 1
			authContext.Scope = "openid"
			authContext.AuthMethods = "pwd"
			if fresh {
				authContext.AuthenticatedAt = &entered
				authContext.Level1VerifiedAt = &entered
				authContext.Level1AuthCompleted = true
			} else {
				authContext.AdoptedSessionAuthTime = &adopted
			}
			ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)

			session := &record.UserSession{ID: 9, UserID: 1, ACRLevel: record.ACRLevel1, AuthMethods: "pwd"}
			user := &record.User{ID: 1, Enabled: true}
			database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, "test-session").Return(session, nil)
			database.On("UserSessionLoadUser", mock.Anything, mock.Anything, session).Return(nil)
			database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").
				Return(&record.Client{ID: 1, ClientIdentifier: "test-client", DefaultACRLevel: record.ACRLevel1}, nil)
			userSessionManager.On("HasValidUserSession", session, testIdleTimeoutInSeconds, testMaxLifetimeInSeconds,
				mock.AnythingOfType("*int64")).Return(true)
			database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(user, nil)
			userSessionManager.On("BindUserSession", mock.Anything, "test-session", int64(1), mock.Anything, fresh, (*int64)(nil), "").
				Return(nil, errs.WithStack(usersession.ErrSessionGone)).Once()

			wantState, wantStep := ceremony.AuthStateRequiresLevel1, "/auth/level1"
			if fresh {
				wantState, wantStep = ceremony.AuthStateReadyToIssueCode, "/auth/issue"
				database.On("GetUserPermissionScopes", mock.Anything, mock.Anything, int64(1)).Return(nil, nil).Once()
				expectCeremonyConfirmed(ceremonyStore, rr, req)
				var minted string
				userSessionManager.On("StartNewUserSession", mock.Anything, int64(1), mock.Anything, int64(0), (*int64)(nil),
					aNewDeviceOf(req, &minted), "", session, testSessionSettings).
					Return(&record.UserSession{ID: 10, SessionIdentifier: "a-session-of-its-own", UserID: 1,
						ACRLevel: record.ACRLevel1, AuthTime: entered}, nil, nil).Once()
				expectNewSessionBound(ceremonyStore, rr, req, 1, "a-session-of-its-own")
				auditLogger.On("Log", mock.Anything, audit.EventStartedNewUserSession, mock.Anything).Return().Once()
				permissionChecker.On("FilterOutScopesWhereUserIsNotAuthorized", mock.Anything, "openid", user).Return("openid", nil)
			}
			ceremonyStore.On("SaveAuthContext", rr, req, mock.MatchedBy(func(ac *ceremony.AuthContext) bool {
				return ac.AuthState == wantState
			})).Return(nil).Once()

			handler.ServeHTTP(rr, req)

			require.Equal(t, http.StatusFound, rr.Code)
			assertStepLocation(t, rr.Header().Get("Location"), wantStep)
		})
	}
}

// A reuse arm that rotates the browser session's identifier asks the ordering rule first (#538).
// Regenerate writes this request's copy of the browser session, read when it began, under the new
// identifier and deletes the old one, so a ceremony a newer sign-in had overtaken rotated the newer
// ceremony's auth context away and put its own back. The check refuses it before the rotation: the
// "no longer active" page, no rotation, no bind, nothing saved. A newer sign-in landing after the
// check is still refused by the bind, under its row lock, with the same page.
func TestHandleAuthCompletedGet_AStaleCeremonyIsRefusedBeforeItRotates(t *testing.T) {
	adopted := time.Date(2026, 10, 10, 8, 0, 0, 0, time.UTC)
	entered := time.Now().UTC().Add(-time.Minute)
	generation := int64(4)

	for _, tc := range []struct {
		name                string
		staleAtCheck        bool
		wantRotationAndBind bool
	}{
		{"the check finds the newer sign-in and nothing rotates", true, false},
		{"a newer sign-in after the check is refused by the bind", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pageRenderer := handlersmocks.NewPageRenderer(t)
			ceremonyStore := handlersmocks.NewCeremonyStore(t)
			userSessionManager := handlersmocks.NewUserSessionManager(t)
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			permissionChecker := handlersmocks.NewPermissionChecker(t)

			handler := buildAuthCompletedGet(authCompletedGetDeps{
				pageRenderer:       pageRenderer,
				ceremonyStore:      ceremonyStore,
				userSessionManager: userSessionManager,
				database:           database,
				templateFS:         fstest.MapFS{},
				auditLogger:        auditLogger,
				permissionChecker:  permissionChecker,
			})

			req, _ := http.NewRequest("GET", "/auth/completed?ceremony="+testCeremonyID, nil)
			req = withSessionSettings(req)
			sessionIdentifier := "test-session"
			req = req.WithContext(reqctx.WithSessionIdentifier(req.Context(), sessionIdentifier))
			rr := httptest.NewRecorder()

			// An SSO ceremony that adopted a level 1 session and stepped up with a code for a level 3
			// client: binding it raises the session, so the plan rotates the identifier.
			authContext := ceremony.NewAuthContext(ceremony.Request{
				CeremonyID:     testCeremonyID,
				ClientID:       "test-client",
				RequestedScope: "openid",
			})
			authContext.AuthState = ceremony.AuthStateAuthenticationCompleted
			authContext.UserID = 1
			authContext.Scope = "openid"
			authContext.AuthMethods = "pwd otp"
			authContext.AuthenticatedAt = &entered
			authContext.AdoptedSessionAuthTime = &adopted
			authContext.Level2EvidenceGeneration = &generation
			ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)

			session := &record.UserSession{ID: 9, UserID: 1, ACRLevel: record.ACRLevel1, AuthMethods: "pwd",
				AuthTime: adopted, Level2Generation: generation}
			database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, sessionIdentifier).Return(session, nil)
			database.On("UserSessionLoadUser", mock.Anything, mock.Anything, session).Return(nil)
			client := &record.Client{ID: 1, ClientIdentifier: "test-client", DefaultACRLevel: record.ACRLevel2Mandatory}
			database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(client, nil)
			userSessionManager.On("HasValidUserSession", session, testIdleTimeoutInSeconds, testMaxLifetimeInSeconds,
				mock.AnythingOfType("*int64")).Return(true)
			database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).
				Return(&record.User{ID: 1, Enabled: true, OTPEnabled: true, Level2Generation: generation}, nil).Once()

			// The check is handed the authentication the bind would be: the adopted instant and the
			// code's.
			handed := mock.MatchedBy(func(a usersession.Authentication) bool {
				return a.AdoptedAuthTime != nil && a.AdoptedAuthTime.Equal(adopted) &&
					a.AuthTime != nil && a.AuthTime.Equal(entered)
			})
			userSessionManager.On("AuthenticationIsStale", mock.Anything, sessionIdentifier, handed).
				Return(tc.staleAtCheck, nil).Once()
			if tc.wantRotationAndBind {
				ceremonyStore.On("RegenerateSession", rr, req, testCeremonyID, int64(1)).Return(nil).Once()
				userSessionManager.On("BindUserSession", mock.Anything, sessionIdentifier, int64(1), handed, false, (*int64)(nil), "").
					Return(nil, errs.WithStack(usersession.ErrStaleAuthentication)).Once()
			}
			expectCeremonyNoLongerActive(t, pageRenderer, rr, req)

			handler.ServeHTTP(rr, req)

			if !tc.wantRotationAndBind {
				ceremonyStore.AssertNotCalled(t, "RegenerateSession", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
				userSessionManager.AssertNotCalled(t, "BindUserSession", mock.Anything, mock.Anything, mock.Anything,
					mock.Anything, mock.Anything, mock.Anything, mock.Anything)
			}
			ceremonyStore.AssertNotCalled(t, "SaveAuthContext", mock.Anything, mock.Anything, mock.Anything)
			auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
			pageRenderer.AssertNotCalled(t, "InternalServerError", mock.Anything, mock.Anything, mock.Anything)
		})
	}
}

// Each of /auth/completed's three saves, finding the browser session holding another ceremony,
// answers the "no longer active" page and goes no further (#579). The binding before the last two
// stands, as it does when a save fails: the session is the user's.
func TestHandleAuthCompletedGet_ASaveFindingItsCeremonyReplacedAnswersNoLongerActive(t *testing.T) {
	for _, tc := range []struct {
		name            string
		consentRequired bool
	}{
		{name: "a ceremony replaced before the save to issuance answers no longer active"},
		{name: "a ceremony replaced before the save to consent answers no longer active", consentRequired: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pageRenderer := handlersmocks.NewPageRenderer(t)
			ceremonyStore := handlersmocks.NewCeremonyStore(t)
			userSessionManager := handlersmocks.NewUserSessionManager(t)
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			permissionChecker := handlersmocks.NewPermissionChecker(t)

			handler := buildAuthCompletedGet(authCompletedGetDeps{
				pageRenderer:       pageRenderer,
				ceremonyStore:      ceremonyStore,
				userSessionManager: userSessionManager,
				database:           database,
				templateFS:         fstest.MapFS{},
				auditLogger:        auditLogger,
				permissionChecker:  permissionChecker,
			})

			req, _ := http.NewRequest("GET", "/auth/completed?ceremony="+testCeremonyID, nil)
			req = withSessionSettings(req)
			rr := httptest.NewRecorder()

			pwdAuthTime := time.Now().UTC()
			sessionIdentifier := "new-test-session"
			req = req.WithContext(reqctx.WithSessionIdentifier(req.Context(), sessionIdentifier))

			authContext := ceremony.NewAuthContext(ceremony.Request{
				CeremonyID: testCeremonyID,
				ClientID:   "test-client",
			})
			authContext.AuthState = ceremony.AuthStateAuthenticationCompleted
			authContext.UserID = 1
			authContext.Scope = "openid profile"
			authContext.AuthMethods = "pwd"
			authContext.AuthStateGeneration = 7
			authContext.AuthenticatedAt = &pwdAuthTime
			authContext.Level1VerifiedAt = &pwdAuthTime
			authContext.Level1AuthCompleted = true
			ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)
			database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, sessionIdentifier).Return(nil, nil)
			database.On("UserSessionLoadUser", mock.Anything, mock.Anything, (*record.UserSession)(nil)).Return(nil)
			database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(&record.Client{
				ID:                       1,
				ClientIdentifier:         "test-client",
				ConsentRequired:          tc.consentRequired,
				DefaultACRLevel:          record.ACRLevel1,
				AuthorizationCodeEnabled: true,
			}, nil)
			userSessionManager.On("HasValidUserSession", (*record.UserSession)(nil), testIdleTimeoutInSeconds, testMaxLifetimeInSeconds, mock.AnythingOfType("*int64")).Return(false)
			var minted string
			userSessionManager.On("StartNewUserSession", theContextOf(req), int64(1), mock.Anything, int64(7), (*int64)(nil), aNewDeviceOf(req, &minted), "", (*record.UserSession)(nil), testSessionSettings).
				Return(&record.UserSession{ID: 1, SessionIdentifier: "new-session-of-user-1", UserID: 1, ACRLevel: record.ACRLevel1, AuthTime: time.Now().UTC()}, nil, nil)
			expectNewSessionBound(ceremonyStore, rr, req, 1, "new-session-of-user-1")
			auditLogger.On("Log", mock.Anything, audit.EventStartedNewUserSession, mock.Anything).Return().Once()
			user := &record.User{ID: 1, Enabled: true, AuthStateGeneration: 7}
			database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(user, nil)
			database.On("GetUserPermissionScopes", mock.Anything, mock.Anything, int64(1)).Return(nil, nil).Once()
			permissionChecker.On("FilterOutScopesWhereUserIsNotAuthorized", mock.Anything, "openid profile", user).Return("openid profile", nil)
			expectStepSaveReplaced(t, ceremonyStore, pageRenderer, rr, req)

			expectCeremonyConfirmed(ceremonyStore, rr, req)

			handler.ServeHTTP(rr, req)

			assert.Equal(t, minted, deviceCookieOf(t, rr).Value, "the device cookie holds the identifier the session was recorded with")

			assertAnsweredNoLongerActive(t, rr)
			pageRenderer.AssertExpectations(t)
			ceremonyStore.AssertExpectations(t)
			userSessionManager.AssertExpectations(t)
			database.AssertExpectations(t)
			auditLogger.AssertExpectations(t)
			permissionChecker.AssertExpectations(t)
		})
	}

	t.Run("a ceremony replaced before the restart's save answers no longer active", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		userSessionManager := handlersmocks.NewUserSessionManager(t)
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		permissionChecker := handlersmocks.NewPermissionChecker(t)

		handler := buildAuthCompletedGet(authCompletedGetDeps{
			pageRenderer:       pageRenderer,
			ceremonyStore:      ceremonyStore,
			userSessionManager: userSessionManager,
			database:           database,
			templateFS:         fstest.MapFS{},
			auditLogger:        auditLogger,
			permissionChecker:  permissionChecker,
		})

		req, _ := http.NewRequest("GET", "/auth/completed?ceremony="+testCeremonyID, nil)
		req = withSessionSettings(req)
		rr := httptest.NewRecorder()

		sessionIdentifier := "terminated-session"
		req = req.WithContext(reqctx.WithSessionIdentifier(req.Context(), sessionIdentifier))

		// An SSO ceremony whose session ended mid-flight: restart route 1.
		authContext := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID: testCeremonyID,
			ClientID:   "test-client",
		})
		authContext.AuthState = ceremony.AuthStateAuthenticationCompleted
		authContext.UserID = 1
		authContext.Scope = "openid profile"
		authContext.AuthMethods = "pwd"
		authContext.AuthStateGeneration = 7
		ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)
		database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, sessionIdentifier).Return(nil, nil)
		database.On("UserSessionLoadUser", mock.Anything, mock.Anything, (*record.UserSession)(nil)).Return(nil)
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(&record.Client{
			ID:                       1,
			ClientIdentifier:         "test-client",
			DefaultACRLevel:          record.ACRLevel1,
			AuthorizationCodeEnabled: true,
		}, nil)
		userSessionManager.On("HasValidUserSession", (*record.UserSession)(nil), testIdleTimeoutInSeconds, testMaxLifetimeInSeconds, mock.AnythingOfType("*int64")).Return(false)
		expectStepSaveReplaced(t, ceremonyStore, pageRenderer, rr, req)

		handler.ServeHTTP(rr, req)

		assertAnsweredNoLongerActive(t, rr)
		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		userSessionManager.AssertExpectations(t)
		database.AssertExpectations(t)
	})
}
