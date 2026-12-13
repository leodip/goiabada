package revocation

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/backchannel"
	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// expectTerminationWrites registers the three writes every termination makes, with nothing to
// revoke.
func expectTerminationWrites(db *datamocks.Database) {
	db.On("DeleteUserSession", mock.Anything, revokeTx, terminateSessionID).Return(nil).Once()
	db.On("RevokeCodesBySessionIdentifier", mock.Anything, revokeTx, terminateSid).Return(int64(0), nil).Once()
	db.On("GetRefreshTokensBySessionIdentifier", mock.Anything, revokeTx, terminateSid).
		Return([]*record.RefreshToken{}, nil).Once()
}

// TestTerminateUserSessionTx_ALiveSessionNamesTheAppsToTell: ending a session that was still valid
// collects, inside the termination's transaction and under the session's row, a logout token for
// each app on the session that registered a back-channel logout URI, naming the user's subject and
// the session (#784 decisions 1 and 3). An app without a URI is sent nothing.
func TestTerminateUserSessionTx_ALiveSessionNamesTheAppsToTell(t *testing.T) {
	db := datamocks.NewDatabase(t)

	db.On("GetUserByID", mock.Anything, mock.Anything, revokeUserID).
		Return(&record.User{ID: revokeUserID, Subject: "subject-of-7"}, nil).Once()
	datamocks.ExpectRunInTransaction(db, revokeTx)
	db.On("AcquireUserSessionRow", mock.Anything, revokeTx, terminateSid).Return(true, nil).Once()
	sessionClients := []record.UserSessionClient{
		{ID: 1, UserSessionID: terminateSessionID, ClientID: 11,
			Client: record.Client{ID: 11, ClientIdentifier: "web", BackchannelLogoutURI: "https://web.example/bc"}},
		{ID: 2, UserSessionID: terminateSessionID, ClientID: 12,
			Client: record.Client{ID: 12, ClientIdentifier: "no-uri"}},
		{ID: 3, UserSessionID: terminateSessionID, ClientID: 13,
			Client: record.Client{ID: 13, ClientIdentifier: "dcr_spa", IsPublic: true, CreatedViaDCR: true,
				BackchannelLogoutURI: "https://spa.example/bc?x=1"}},
	}
	db.On("GetCommittedUserSessionClients", mock.Anything, revokeTx, terminateSessionID).
		Return(sessionClients, nil).Once()
	expectTerminationWrites(db)

	result, err := TerminateUserSessionTx(context.Background(), db, terminatedSession(), true)
	require.NoError(t, err)

	assert.Equal(t, []backchannel.Delivery{
		{ClientID: 11, ClientIdentifier: "web", URI: "https://web.example/bc",
			UserID: revokeUserID, Subject: "subject-of-7", SessionIdentifier: terminateSid},
		{ClientID: 13, ClientIdentifier: "dcr_spa", URI: "https://spa.example/bc?x=1", IsPublic: true, CreatedViaDCR: true,
			UserID: revokeUserID, Subject: "subject-of-7", SessionIdentifier: terminateSid},
	}, result.LogoutDeliveries)

	// Under the session's row, and before its deletion takes the session's apps with it: a ceremony
	// adding an app to the session takes that row first, so it is either counted here or refused.
	acquired := callIndex(t, db, "AcquireUserSessionRow")
	read := callIndex(t, db, "GetCommittedUserSessionClients")
	deleted := callIndex(t, db, "DeleteUserSession")
	assert.Less(t, acquired, read)
	assert.Less(t, read, deleted)
}

// TestTerminateUserSessionTx_ASessionAlreadyGoneTellsNobody: when the session's row is already gone
// once the termination holds its transaction, another end has taken it and told its apps, so this
// one names none.
func TestTerminateUserSessionTx_ASessionAlreadyGoneTellsNobody(t *testing.T) {
	db := datamocks.NewDatabase(t)

	db.On("GetUserByID", mock.Anything, mock.Anything, revokeUserID).
		Return(&record.User{ID: revokeUserID, Subject: "subject-of-7"}, nil).Once()
	datamocks.ExpectRunInTransaction(db, revokeTx)
	db.On("AcquireUserSessionRow", mock.Anything, revokeTx, terminateSid).Return(false, nil).Once()
	expectTerminationWrites(db)

	result, err := TerminateUserSessionTx(context.Background(), db, terminatedSession(), true)
	require.NoError(t, err)

	assert.Empty(t, result.LogoutDeliveries)
	db.AssertNotCalled(t, "GetCommittedUserSessionClients", mock.Anything, mock.Anything, mock.Anything)
}

// TestTerminateUserSessionTx_AnExpiredSessionTellsNobody: a session past its idle timeout or
// maximum lifetime sends nothing when it is ended (#784 decision 1), so nothing is read for it.
func TestTerminateUserSessionTx_AnExpiredSessionTellsNobody(t *testing.T) {
	db := datamocks.NewDatabase(t)

	datamocks.ExpectRunInTransaction(db, revokeTx)
	expectTerminationWrites(db)

	result, err := TerminateUserSessionTx(context.Background(), db, terminatedSession(), false)
	require.NoError(t, err)

	assert.Empty(t, result.LogoutDeliveries)
	db.AssertNotCalled(t, "AcquireUserSessionRow", mock.Anything, mock.Anything, mock.Anything)
	db.AssertNotCalled(t, "GetCommittedUserSessionClients", mock.Anything, mock.Anything, mock.Anything)
}

// hookRefusalError is a caller-defined typed error returned from a transaction hook to verify
// that refusal errors propagate intact without being swallowed or retried.
type hookRefusalError struct {
	reason string
}

func (e *hookRefusalError) Error() string { return e.reason }

// TestTerminateUserSessionWithHooksTx_OrdersHooksAroundSessionLockAndDeliveries verifies the
// exact transaction sequence for guarded session termination (#1135 decision 6): subject is read
// outside the transaction when live, then on tx BeforeSessionLock runs first, AcquireUserSessionRow
// runs second even without a subject, AfterSessionLock runs third even when the session row is
// gone, and only then do recipient reads and destructive work run.
func TestTerminateUserSessionWithHooksTx_OrdersHooksAroundSessionLockAndDeliveries(t *testing.T) {
	t.Run("live session with subject", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		var order []string
		token := &record.RefreshToken{ID: 1, RefreshTokenJTI: "rt-live", FirstRefreshTokenJTI: "fam-live"}

		db.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), revokeUserID).
			Run(func(mock.Arguments) { order = append(order, "read subject") }).
			Return(&record.User{ID: revokeUserID, Subject: "subject-of-7"}, nil).Once()
		datamocks.ExpectRunInTransaction(db, revokeTx)
		db.On("AcquireUserSessionRow", mock.Anything, revokeTx, terminateSid).
			Run(func(mock.Arguments) { order = append(order, "acquire session") }).
			Return(true, nil).Once()
		db.On("GetCommittedUserSessionClients", mock.Anything, revokeTx, terminateSessionID).
			Run(func(mock.Arguments) { order = append(order, "read recipients") }).
			Return([]record.UserSessionClient{
				{ID: 1, UserSessionID: terminateSessionID, ClientID: 11,
					Client: record.Client{ID: 11, ClientIdentifier: "web", BackchannelLogoutURI: "https://web.example/bc"}},
			}, nil).Once()
		db.On("DeleteUserSession", mock.Anything, revokeTx, terminateSessionID).
			Run(func(mock.Arguments) { order = append(order, "delete session") }).
			Return(nil).Once()
		db.On("RevokeCodesBySessionIdentifier", mock.Anything, revokeTx, terminateSid).
			Run(func(mock.Arguments) { order = append(order, "revoke codes") }).
			Return(int64(2), nil).Once()
		db.On("GetRefreshTokensBySessionIdentifier", mock.Anything, revokeTx, terminateSid).
			Run(func(mock.Arguments) { order = append(order, "read tokens") }).
			Return([]*record.RefreshToken{token}, nil).Once()
		db.On("RecordRefreshTokenFamilyRevoked", mock.Anything, revokeTx, "fam-live", ReasonSessionTerminated).
			Run(func(mock.Arguments) { order = append(order, "record family") }).
			Return(true, nil).Once()
		db.On("UpdateRefreshToken", mock.Anything, revokeTx, token).
			Run(func(mock.Arguments) { order = append(order, "revoke token") }).
			Return(nil).Once()

		result, err := TerminateUserSessionWithHooksTx(context.Background(), db, terminatedSession(), true, TerminationHooks{
			BeforeSessionLock: func(tx *sql.Tx) error {
				assert.Same(t, revokeTx, tx)
				order = append(order, "before lock")
				return nil
			},
			AfterSessionLock: func(tx *sql.Tx) error {
				assert.Same(t, revokeTx, tx)
				order = append(order, "after lock")
				return nil
			},
		})

		require.NoError(t, err)
		assert.Equal(t, []string{
			"read subject", "before lock", "acquire session", "after lock",
			"read recipients", "delete session", "revoke codes", "read tokens", "record family", "revoke token",
		}, order)
		assert.Equal(t, TerminationResult{
			RevokedCodeCount:        2,
			RevokedRefreshTokenJTIs: []string{"rt-live"},
			LogoutDeliveries: []backchannel.Delivery{
				{ClientID: 11, ClientIdentifier: "web", URI: "https://web.example/bc",
					UserID: revokeUserID, Subject: "subject-of-7", SessionIdentifier: terminateSid},
			},
		}, result)
	})

	t.Run("live session without subject still acquires session row before after hook", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		var order []string

		db.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), revokeUserID).
			Run(func(mock.Arguments) { order = append(order, "read subject") }).
			Return(nil, nil).Once()
		datamocks.ExpectRunInTransaction(db, revokeTx)
		db.On("AcquireUserSessionRow", mock.Anything, revokeTx, terminateSid).
			Run(func(mock.Arguments) { order = append(order, "acquire session") }).
			Return(true, nil).Once()
		db.On("DeleteUserSession", mock.Anything, revokeTx, terminateSessionID).
			Run(func(mock.Arguments) { order = append(order, "delete session") }).
			Return(nil).Once()
		db.On("RevokeCodesBySessionIdentifier", mock.Anything, revokeTx, terminateSid).
			Return(int64(0), nil).Once()
		db.On("GetRefreshTokensBySessionIdentifier", mock.Anything, revokeTx, terminateSid).
			Return([]*record.RefreshToken{}, nil).Once()

		result, err := TerminateUserSessionWithHooksTx(context.Background(), db, terminatedSession(), true, TerminationHooks{
			BeforeSessionLock: func(tx *sql.Tx) error {
				assert.Same(t, revokeTx, tx)
				order = append(order, "before lock")
				return nil
			},
			AfterSessionLock: func(tx *sql.Tx) error {
				assert.Same(t, revokeTx, tx)
				order = append(order, "after lock")
				return nil
			},
		})

		require.NoError(t, err)
		assert.Equal(t, []string{"read subject", "before lock", "acquire session", "after lock", "delete session"}, order)
		assert.Empty(t, result.LogoutDeliveries)
		assertNotAttempted(t, db, "GetCommittedUserSessionClients")
	})

	t.Run("non-live session still acquires session row before after hook", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		var order []string

		datamocks.ExpectRunInTransaction(db, revokeTx)
		db.On("AcquireUserSessionRow", mock.Anything, revokeTx, terminateSid).
			Run(func(mock.Arguments) { order = append(order, "acquire session") }).
			Return(true, nil).Once()
		db.On("DeleteUserSession", mock.Anything, revokeTx, terminateSessionID).
			Run(func(mock.Arguments) { order = append(order, "delete session") }).
			Return(nil).Once()
		db.On("RevokeCodesBySessionIdentifier", mock.Anything, revokeTx, terminateSid).
			Return(int64(0), nil).Once()
		db.On("GetRefreshTokensBySessionIdentifier", mock.Anything, revokeTx, terminateSid).
			Return([]*record.RefreshToken{}, nil).Once()

		result, err := TerminateUserSessionWithHooksTx(context.Background(), db, terminatedSession(), false, TerminationHooks{
			BeforeSessionLock: func(tx *sql.Tx) error {
				assert.Same(t, revokeTx, tx)
				order = append(order, "before lock")
				return nil
			},
			AfterSessionLock: func(tx *sql.Tx) error {
				assert.Same(t, revokeTx, tx)
				order = append(order, "after lock")
				return nil
			},
		})

		require.NoError(t, err)
		assert.Equal(t, []string{"before lock", "acquire session", "after lock", "delete session"}, order)
		assert.Empty(t, result.LogoutDeliveries)
		assertNotAttempted(t, db, "GetUserByID", "GetCommittedUserSessionClients")
	})

	t.Run("session row already gone still runs after hook before sweep", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		var order []string

		db.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), revokeUserID).
			Return(&record.User{ID: revokeUserID, Subject: "subject-of-7"}, nil).Once()
		datamocks.ExpectRunInTransaction(db, revokeTx)
		db.On("AcquireUserSessionRow", mock.Anything, revokeTx, terminateSid).
			Run(func(mock.Arguments) { order = append(order, "acquire session") }).
			Return(false, nil).Once()
		db.On("DeleteUserSession", mock.Anything, revokeTx, terminateSessionID).
			Run(func(mock.Arguments) { order = append(order, "delete session") }).
			Return(nil).Once()
		db.On("RevokeCodesBySessionIdentifier", mock.Anything, revokeTx, terminateSid).
			Return(int64(1), nil).Once()
		db.On("GetRefreshTokensBySessionIdentifier", mock.Anything, revokeTx, terminateSid).
			Return([]*record.RefreshToken{}, nil).Once()

		result, err := TerminateUserSessionWithHooksTx(context.Background(), db, terminatedSession(), true, TerminationHooks{
			BeforeSessionLock: func(tx *sql.Tx) error {
				order = append(order, "before lock")
				return nil
			},
			AfterSessionLock: func(tx *sql.Tx) error {
				order = append(order, "after lock")
				return nil
			},
		})

		require.NoError(t, err)
		assert.Equal(t, []string{"before lock", "acquire session", "after lock", "delete session"}, order)
		assert.Equal(t, int64(1), result.RevokedCodeCount)
		assert.Empty(t, result.LogoutDeliveries)
		assertNotAttempted(t, db, "GetCommittedUserSessionClients")
	})

	t.Run("nil after hook still runs before hook and acquires session row", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		var order []string

		db.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), revokeUserID).
			Return(nil, nil).Once()
		datamocks.ExpectRunInTransaction(db, revokeTx)
		db.On("AcquireUserSessionRow", mock.Anything, revokeTx, terminateSid).
			Run(func(mock.Arguments) { order = append(order, "acquire session") }).
			Return(true, nil).Once()
		db.On("DeleteUserSession", mock.Anything, revokeTx, terminateSessionID).
			Run(func(mock.Arguments) { order = append(order, "delete session") }).
			Return(nil).Once()
		db.On("RevokeCodesBySessionIdentifier", mock.Anything, revokeTx, terminateSid).
			Return(int64(0), nil).Once()
		db.On("GetRefreshTokensBySessionIdentifier", mock.Anything, revokeTx, terminateSid).
			Return([]*record.RefreshToken{}, nil).Once()

		_, err := TerminateUserSessionWithHooksTx(context.Background(), db, terminatedSession(), true, TerminationHooks{
			BeforeSessionLock: func(tx *sql.Tx) error {
				order = append(order, "before lock")
				return nil
			},
		})

		require.NoError(t, err)
		assert.Equal(t, []string{"before lock", "acquire session", "delete session"}, order)
	})
}

// TestTerminateUserSessionWithHooksTx_HookErrorStopsBeforeRecipientsAndSweep verifies that an
// error from either hook or from AcquireUserSessionRow rolls back with the zero result, propagates
// caller error types intact without retrying, and reaches no recipient read or destructive sweep.
func TestTerminateUserSessionWithHooksTx_HookErrorStopsBeforeRecipientsAndSweep(t *testing.T) {
	t.Run("before session lock error", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		refused := &hookRefusalError{reason: "lock failed"}
		db.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), revokeUserID).
			Return(&record.User{ID: revokeUserID, Subject: "subject-of-7"}, nil).Once()
		datamocks.ExpectRunInTransaction(db, revokeTx)
		afterCalled := false

		result, err := TerminateUserSessionWithHooksTx(context.Background(), db, terminatedSession(), true, TerminationHooks{
			BeforeSessionLock: func(*sql.Tx) error { return refused },
			AfterSessionLock:  func(*sql.Tx) error { afterCalled = true; return nil },
		})

		var got *hookRefusalError
		require.ErrorAs(t, err, &got)
		assert.Same(t, refused, got)
		assert.Equal(t, TerminationResult{}, result)
		assert.False(t, afterCalled)
		assertNotAttempted(t, db, "AcquireUserSessionRow", "GetCommittedUserSessionClients",
			"DeleteUserSession", "RevokeCodesBySessionIdentifier", "GetRefreshTokensBySessionIdentifier")
	})

	t.Run("acquire session row error skips after hook", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		boom := errors.New("lock timeout")
		db.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), revokeUserID).
			Return(&record.User{ID: revokeUserID, Subject: "subject-of-7"}, nil).Once()
		datamocks.ExpectRunInTransaction(db, revokeTx)
		db.On("AcquireUserSessionRow", mock.Anything, revokeTx, terminateSid).Return(false, boom).Once()
		afterCalled := false

		result, err := TerminateUserSessionWithHooksTx(context.Background(), db, terminatedSession(), true, TerminationHooks{
			BeforeSessionLock: func(*sql.Tx) error { return nil },
			AfterSessionLock:  func(*sql.Tx) error { afterCalled = true; return nil },
		})

		require.ErrorIs(t, err, boom)
		assert.Equal(t, TerminationResult{}, result)
		assert.False(t, afterCalled)
		assertNotAttempted(t, db, "GetCommittedUserSessionClients",
			"DeleteUserSession", "RevokeCodesBySessionIdentifier", "GetRefreshTokensBySessionIdentifier")
	})

	t.Run("after session lock refusal stops before recipient read and sweep", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		refused := &hookRefusalError{reason: "target became administrator"}
		db.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), revokeUserID).
			Return(&record.User{ID: revokeUserID, Subject: "subject-of-7"}, nil).Once()
		datamocks.ExpectRunInTransaction(db, revokeTx)
		db.On("AcquireUserSessionRow", mock.Anything, revokeTx, terminateSid).Return(true, nil).Once()

		result, err := TerminateUserSessionWithHooksTx(context.Background(), db, terminatedSession(), true, TerminationHooks{
			BeforeSessionLock: func(*sql.Tx) error { return nil },
			AfterSessionLock:  func(*sql.Tx) error { return refused },
		})

		var got *hookRefusalError
		require.ErrorAs(t, err, &got)
		assert.Same(t, refused, got)
		assert.Equal(t, TerminationResult{}, result)
		assertNotAttempted(t, db, "GetCommittedUserSessionClients",
			"DeleteUserSession", "RevokeCodesBySessionIdentifier", "GetRefreshTokensBySessionIdentifier")
	})

	t.Run("after session lock refusal stops before sweep when session row is gone", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		refused := &hookRefusalError{reason: "target became administrator"}
		db.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), revokeUserID).
			Return(&record.User{ID: revokeUserID, Subject: "subject-of-7"}, nil).Once()
		datamocks.ExpectRunInTransaction(db, revokeTx)
		db.On("AcquireUserSessionRow", mock.Anything, revokeTx, terminateSid).Return(false, nil).Once()

		result, err := TerminateUserSessionWithHooksTx(context.Background(), db, terminatedSession(), true, TerminationHooks{
			BeforeSessionLock: func(*sql.Tx) error { return nil },
			AfterSessionLock:  func(*sql.Tx) error { return refused },
		})

		var got *hookRefusalError
		require.ErrorAs(t, err, &got)
		assert.Same(t, refused, got)
		assert.Equal(t, TerminationResult{}, result)
		assertNotAttempted(t, db, "GetCommittedUserSessionClients",
			"DeleteUserSession", "RevokeCodesBySessionIdentifier", "GetRefreshTokensBySessionIdentifier")
	})

	t.Run("unusable session rejected before hooks or transaction", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		hookCalled := false
		hooks := TerminationHooks{
			BeforeSessionLock: func(*sql.Tx) error { hookCalled = true; return nil },
			AfterSessionLock:  func(*sql.Tx) error { hookCalled = true; return nil },
		}

		result, err := TerminateUserSessionWithHooksTx(context.Background(), db, nil, true, hooks)
		require.Error(t, err)
		assert.Equal(t, TerminationResult{}, result)
		assert.False(t, hookCalled)
		assertNotAttempted(t, db, "GetUserByID", "RunInTransaction")
	})
}

// The two sessions and the apps of the user-wide and session-specific fixtures below: session 1
// still valid, session 2 not. Liveness is the notice's judgement, so the fixture names it directly.
const (
	liveSessionID    = int64(1)
	liveSessionSid   = "sid-live"
	expiredSessionID = int64(2)
	expiredSid       = "sid-expired"
)

func noticeSessions() []record.UserSession {
	// Out of id order, as the query may answer them: the rows are taken in id order.
	return []record.UserSession{
		{ID: expiredSessionID, UserID: revokeUserID, SessionIdentifier: expiredSid},
		{ID: liveSessionID, UserID: revokeUserID, SessionIdentifier: liveSessionSid},
	}
}

func liveOnly(session *record.UserSession) bool { return session.SessionIdentifier == liveSessionSid }

// The apps: onBoth (21) is on both sessions; onExpired (22) on the expired one; noURI (23) on the live
// one with no back-channel logout URI; sidRequired (24) requires sid and is on both; grantOnly (25)
// holds only a refresh token; grantNoURI (26) holds one and has no URI.
var (
	onBoth      = record.Client{ID: 21, ClientIdentifier: "on-both", BackchannelLogoutURI: "https://both.example/bc"}
	onExpired   = record.Client{ID: 22, ClientIdentifier: "on-expired", BackchannelLogoutURI: "https://expired.example/bc"}
	noURI       = record.Client{ID: 23, ClientIdentifier: "no-uri"}
	sidRequired = record.Client{ID: 24, ClientIdentifier: "sid-required", BackchannelLogoutURI: "https://sid.example/bc",
		BackchannelLogoutSessionRequired: true}
	grantOnly = record.Client{ID: 25, ClientIdentifier: "grant-only", BackchannelLogoutURI: "https://grant.example/bc",
		IsPublic: true, CreatedViaDCR: true}
	grantNoURI = record.Client{ID: 26, ClientIdentifier: "grant-no-uri"}
)

// expectSessionApps registers the row and the apps of one session.
func expectSessionApps(db *datamocks.Database, sid string, sessionID int64, held bool, clients ...record.Client) {
	db.On("AcquireUserSessionRow", mock.Anything, revokeTx, sid).Return(held, nil).Once()
	if !held {
		return
	}
	sessionClients := make([]record.UserSessionClient, len(clients))
	for i, client := range clients {
		sessionClients[i] = record.UserSessionClient{UserSessionID: sessionID, ClientID: client.ID, Client: client}
	}
	db.On("GetCommittedUserSessionClients", mock.Anything, revokeTx, sessionID).Return(sessionClients, nil).Once()
}

// expectSweep registers the generation increment and the sweep of the two sessions with no tokens,
// keeping keptSid's session when it is set.
func expectSweep(db *datamocks.Database, keptSid string) {
	db.On("IncrementUserAuthStateGeneration", mock.Anything, revokeTx, revokeUserID).Return(revokeNewGeneration, nil).Once()
	db.On("DeleteRememberedBrowsersByUserID", mock.Anything, revokeTx, revokeUserID).Return(int64(0), nil).Once()
	db.On("GetUserSessionsByUserID", mock.Anything, revokeTx, revokeUserID).Return(noticeSessions(), nil).Once()
	for _, session := range noticeSessions() {
		if session.SessionIdentifier == keptSid {
			db.On("PromoteUserSessionGeneration", mock.Anything, revokeTx, session.ID, revokeNewGeneration).Return(nil).Once()
			continue
		}
		db.On("DeleteUserSession", mock.Anything, revokeTx, session.ID).Return(nil).Once()
	}
	db.On("GetRefreshTokensByUserID", mock.Anything, revokeTx, revokeUserID).Return([]*record.RefreshToken{}, nil).Once()
	if keptSid != "" {
		db.On("GetRefreshTokensBySessionIdentifier", mock.Anything, revokeTx, keptSid).Return([]*record.RefreshToken{}, nil).Once()
	}
	db.On("PromoteRefreshTokenGenerations", mock.Anything, revokeTx, []int64{}, revokeNewGeneration).Return(nil).Once()
}

// subOnly is the sub-only token to client a user-wide end sends.
func subOnly(client record.Client) backchannel.Delivery {
	return backchannel.Delivery{ClientID: client.ID, ClientIdentifier: client.ClientIdentifier,
		URI: client.BackchannelLogoutURI, IsPublic: client.IsPublic, CreatedViaDCR: client.CreatedViaDCR,
		UserID: revokeUserID, Subject: "subject-of-7"}
}

// withSid is the sub+sid token about session sid to client.
func withSid(client record.Client, sid string) backchannel.Delivery {
	delivery := subOnly(client)
	delivery.SessionIdentifier = sid
	return delivery
}

// TestRevokeUserAuthState_AUserWideEndTellsEveryAppThatKnewTheUser: a user-wide end sends one sub-only
// token to each app with a URI that was on any of the user's sessions, valid or not, or holds one of
// the user's usable refresh tokens, and a sub+sid token for each valid session to an app requiring
// sid, which a grant alone tells nothing (#784 decision 3). The apps are read under each session's
// row, in id order, before the session's deletion, and the grants before the token sweep.
func TestRevokeUserAuthState_AUserWideEndTellsEveryAppThatKnewTheUser(t *testing.T) {
	db := datamocks.NewDatabase(t)
	expectSweep(db, "")
	expectSessionApps(db, liveSessionSid, liveSessionID, true, onBoth, noURI, sidRequired)
	expectSessionApps(db, expiredSid, expiredSessionID, true, onBoth, onExpired, sidRequired)
	db.On("GetUsableRefreshTokenClientIDsByUserID", mock.Anything, revokeTx, revokeUserID, mock.Anything).
		Return([]int64{grantOnly.ID, onBoth.ID, sidRequired.ID, grantNoURI.ID}, nil).Once()
	// onBoth was read on a session already; the others are read now.
	db.On("GetClientsByIDs", mock.Anything, revokeTx, []int64{grantOnly.ID, sidRequired.ID, grantNoURI.ID}).
		Return([]record.Client{grantOnly, sidRequired, grantNoURI}, nil).Once()

	result, err := RevokeUserAuthState(context.Background(), db, revokeTx, revokeUserID, "",
		LogoutNotice{Subject: "subject-of-7", UserWide: true, Live: liveOnly})
	require.NoError(t, err)

	assert.Equal(t, []backchannel.Delivery{
		withSid(sidRequired, liveSessionSid),
		subOnly(onBoth),
		subOnly(onExpired),
		subOnly(grantOnly),
	}, result.LogoutDeliveries)

	// Each session's row is taken, and its apps read, before any session is deleted; the grants are
	// read before the sweep revokes them.
	firstDelete := callIndex(t, db, "DeleteUserSession")
	for _, call := range db.Calls[firstDelete:] {
		assert.NotEqual(t, "GetCommittedUserSessionClients", call.Method, "a session's apps are read before any deletion")
	}
	assert.Less(t, callIndex(t, db, "GetUsableRefreshTokenClientIDsByUserID"), callIndex(t, db, "GetRefreshTokensByUserID"))
	var acquired []string
	for _, call := range db.Calls {
		if call.Method == "AcquireUserSessionRow" {
			acquired = append(acquired, call.Arguments[2].(string))
		}
	}
	assert.Equal(t, []string{liveSessionSid, expiredSid}, acquired, "the rows are taken in id order")
}

// TestRevokeUserAuthState_AUserWideEndSkipsASessionAlreadyGone: a session whose row is gone when the
// end holds its transaction was ended by someone else, so its apps are not read; an app on it that
// holds a grant is still told through the grant.
func TestRevokeUserAuthState_AUserWideEndSkipsASessionAlreadyGone(t *testing.T) {
	db := datamocks.NewDatabase(t)
	expectSweep(db, "")
	expectSessionApps(db, liveSessionSid, liveSessionID, false)
	expectSessionApps(db, expiredSid, expiredSessionID, true, onExpired)
	db.On("GetUsableRefreshTokenClientIDsByUserID", mock.Anything, revokeTx, revokeUserID, mock.Anything).
		Return([]int64{onExpired.ID}, nil).Once()

	result, err := RevokeUserAuthState(context.Background(), db, revokeTx, revokeUserID, "",
		LogoutNotice{Subject: "subject-of-7", UserWide: true, Live: liveOnly})
	require.NoError(t, err)

	assert.Equal(t, []backchannel.Delivery{subOnly(onExpired)}, result.LogoutDeliveries)
	db.AssertNotCalled(t, "GetCommittedUserSessionClients", mock.Anything, revokeTx, liveSessionID)
	db.AssertNotCalled(t, "GetClientsByIDs", mock.Anything, mock.Anything, mock.Anything)
}

// TestRevokeUserAuthState_ASessionSpecificEndTellsTheEndedValidSessionsApps: the user's own password
// change keeps one session and ends the others. Each app on an ended session that was still valid
// gets a sub+sid token for it, whether or not it requires sid; the expired session, the kept session
// and the grants tell nobody, so none of them is read (#784 decisions 1 and 3).
func TestRevokeUserAuthState_ASessionSpecificEndTellsTheEndedValidSessionsApps(t *testing.T) {
	db := datamocks.NewDatabase(t)
	sessions := []record.UserSession{
		{ID: 3, UserID: revokeUserID, SessionIdentifier: revokeKeepSid},
		{ID: liveSessionID, UserID: revokeUserID, SessionIdentifier: liveSessionSid},
		{ID: expiredSessionID, UserID: revokeUserID, SessionIdentifier: expiredSid},
	}
	db.On("IncrementUserAuthStateGeneration", mock.Anything, revokeTx, revokeUserID).Return(revokeNewGeneration, nil).Once()
	db.On("DeleteRememberedBrowsersByUserID", mock.Anything, revokeTx, revokeUserID).Return(int64(0), nil).Once()
	db.On("GetUserSessionsByUserID", mock.Anything, revokeTx, revokeUserID).Return(sessions, nil).Once()
	db.On("PromoteUserSessionGeneration", mock.Anything, revokeTx, int64(3), revokeNewGeneration).Return(nil).Once()
	db.On("DeleteUserSession", mock.Anything, revokeTx, liveSessionID).Return(nil).Once()
	db.On("DeleteUserSession", mock.Anything, revokeTx, expiredSessionID).Return(nil).Once()
	db.On("GetRefreshTokensByUserID", mock.Anything, revokeTx, revokeUserID).Return([]*record.RefreshToken{}, nil).Once()
	db.On("GetRefreshTokensBySessionIdentifier", mock.Anything, revokeTx, revokeKeepSid).Return([]*record.RefreshToken{}, nil).Once()
	db.On("PromoteRefreshTokenGenerations", mock.Anything, revokeTx, []int64{}, revokeNewGeneration).Return(nil).Once()
	expectSessionApps(db, liveSessionSid, liveSessionID, true, onBoth, noURI, sidRequired)

	live := func(session *record.UserSession) bool { return session.SessionIdentifier != expiredSid }
	result, err := RevokeUserAuthState(context.Background(), db, revokeTx, revokeUserID, revokeKeepSid,
		LogoutNotice{Subject: "subject-of-7", Live: live})
	require.NoError(t, err)

	assert.Equal(t, []backchannel.Delivery{
		withSid(onBoth, liveSessionSid),
		withSid(sidRequired, liveSessionSid),
	}, result.LogoutDeliveries)
	assert.Less(t, callIndex(t, db, "GetCommittedUserSessionClients"), callIndex(t, db, "DeleteUserSession"))
	db.AssertNotCalled(t, "AcquireUserSessionRow", mock.Anything, revokeTx, revokeKeepSid)
	db.AssertNotCalled(t, "AcquireUserSessionRow", mock.Anything, revokeTx, expiredSid)
	db.AssertNotCalled(t, "GetUsableRefreshTokenClientIDsByUserID", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
}

// TestRevokeUserAuthState_NoNoticeTellsNobody: without a subject the revocation reads no app at all.
func TestRevokeUserAuthState_NoNoticeTellsNobody(t *testing.T) {
	db := datamocks.NewDatabase(t)
	expectSweep(db, "")

	result, err := RevokeUserAuthState(context.Background(), db, revokeTx, revokeUserID, "",
		LogoutNotice{UserWide: true, Live: liveOnly})
	require.NoError(t, err)

	assert.Empty(t, result.LogoutDeliveries)
	db.AssertNotCalled(t, "AcquireUserSessionRow", mock.Anything, mock.Anything, mock.Anything)
	db.AssertNotCalled(t, "GetUsableRefreshTokenClientIDsByUserID", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
}

// TestUserWideDeliveries_ReadsTheUsersSessionsAndGrants: the deletion's collection is the user-wide
// shape over the user's sessions as it reads them.
func TestUserWideDeliveries_ReadsTheUsersSessionsAndGrants(t *testing.T) {
	db := datamocks.NewDatabase(t)
	db.On("GetUserSessionsByUserID", mock.Anything, revokeTx, revokeUserID).Return(noticeSessions(), nil).Once()
	expectSessionApps(db, liveSessionSid, liveSessionID, true, sidRequired)
	expectSessionApps(db, expiredSid, expiredSessionID, true, onExpired, sidRequired)
	db.On("GetUsableRefreshTokenClientIDsByUserID", mock.Anything, revokeTx, revokeUserID, mock.Anything).
		Return([]int64{grantOnly.ID}, nil).Once()
	db.On("GetClientsByIDs", mock.Anything, revokeTx, []int64{grantOnly.ID}).Return([]record.Client{grantOnly}, nil).Once()

	deliveries, err := UserWideDeliveries(context.Background(), db, revokeTx, revokeUserID, "subject-of-7", liveOnly)
	require.NoError(t, err)

	assert.Equal(t, []backchannel.Delivery{
		withSid(sidRequired, liveSessionSid),
		subOnly(onExpired),
		subOnly(grantOnly),
	}, deliveries)
}

func TestLiveUnder(t *testing.T) {
	now := time.Now().UTC()
	live := LiveUnder(&record.Settings{
		UserSessionIdleTimeoutInSeconds: 600,
		UserSessionMaxLifetimeInSeconds: 3600,
	})

	active := &record.UserSession{
		Started:      now.Add(-30 * time.Minute),
		LastAccessed: now.Add(-1 * time.Minute),
	}
	idleExpired := &record.UserSession{
		Started:      now.Add(-20 * time.Minute),
		LastAccessed: now.Add(-15 * time.Minute),
	}
	maxExpired := &record.UserSession{
		Started:      now.Add(-2 * time.Hour),
		LastAccessed: now.Add(-1 * time.Minute),
	}

	assert.True(t, live(active))
	assert.False(t, live(idleExpired))
	assert.False(t, live(maxExpired))
	assert.False(t, live(nil))
	assert.False(t, LiveUnder(nil)(active))

	// A session kept signed in is judged by the kept lifetimes, and only while the deployment lets
	// each user choose.
	keptSettings := func(mode record.KeepSignedIn) *record.Settings {
		return &record.Settings{
			KeepSignedIn:                     mode,
			UserSessionIdleTimeoutInSeconds:  600,
			UserSessionMaxLifetimeInSeconds:  3600,
			KeepSignedInIdleTimeoutInSeconds: 7200,
			KeepSignedInMaxLifetimeInSeconds: 86400,
		}
	}
	keptIdle := &record.UserSession{
		Started:      now.Add(-20 * time.Minute),
		LastAccessed: now.Add(-15 * time.Minute),
		KeepSignedIn: true,
	}
	assert.True(t, LiveUnder(keptSettings(record.KeepSignedInAsk))(keptIdle), "kept and idle 15 minutes, under a 2 hour kept idle timeout")
	assert.False(t, LiveUnder(keptSettings(record.KeepSignedInNever))(keptIdle), "the kept lifetimes apply only when each user may choose")
	assert.False(t, LiveUnder(keptSettings(record.KeepSignedInAsk))(idleExpired), "an unticked session keeps the regular idle timeout")
}
