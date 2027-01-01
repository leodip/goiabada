package datatests

import (
	"context"
	"database/sql"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/usersession"
	"github.com/stretchr/testify/require"
)

// On SQL Server under its default locking READ COMMITTED (READ_COMMITTED_SNAPSHOT off), a sign-in
// inserts its new user_sessions and user_session_clients rows inside its transaction and then reads
// the user's sessions and, for each still-valid removed session, that session's apps. Without an
// index seek hint, SQL Server can scan those tables and wait on another user's uncommitted sign-in,
// forming deadlock cycles that exhaust transaction retries (#1071). A bind of a second app to an
// existing session and the batch read of several sessions' apps hit the same wait when they read
// user_session_clients.
//
// Each read carries WITH (FORCESEEK) on SQL Server so it seeks its index instead of scanning past
// unrelated users' uncommitted rows. This test holds one user's sign-in open right after both
// inserts and proves unrelated users' operations and the batch read of several sessions' apps
// finish before a short deadline.

// holdAfterSignInInsertsDatabase counts a sign-in's transaction attempts and holds the transaction
// open after its new session's app association has been inserted (so both the user_sessions row and
// the user_session_clients row are uncommitted) until release is closed or ctx is cancelled. heldTx
// is that transaction, set before held is closed.
type holdAfterSignInInsertsDatabase struct {
	data.Database
	attempts atomic.Int64
	heldTx   *sql.Tx
	held     chan struct{}
	heldOnce sync.Once
	release  chan struct{}
}

func (d *holdAfterSignInInsertsDatabase) RunInTransaction(ctx context.Context, fn func(tx *sql.Tx) error) error {
	return d.Database.RunInTransaction(ctx, func(tx *sql.Tx) error {
		d.attempts.Add(1)
		return fn(tx)
	})
}

func (d *holdAfterSignInInsertsDatabase) CreateUserSessionClient(ctx context.Context, tx *sql.Tx, usc *record.UserSessionClient) error {
	if err := d.Database.CreateUserSessionClient(ctx, tx, usc); err != nil {
		return err
	}
	d.heldOnce.Do(func() {
		d.heldTx = tx
		close(d.held)
		select {
		case <-d.release:
		case <-ctx.Done():
		}
	})
	return nil
}

// txAttemptCounter counts how many times RunInTransaction invokes its body for one operation.
type txAttemptCounter struct {
	data.Database
	attempts atomic.Int64
}

func (d *txAttemptCounter) RunInTransaction(ctx context.Context, fn func(tx *sql.Tx) error) error {
	return d.Database.RunInTransaction(ctx, func(tx *sql.Tx) error {
		d.attempts.Add(1)
		return fn(tx)
	})
}

// TestSessionReads_DoNotWaitOnAnotherUsersUncommittedSignIn holds one user's sign-in inside its
// transaction after inserting its session and app association, and verifies on SQL Server that:
//   - another user's sign-in replacing a still-valid same-device session (which reads the user's
//     sessions and the removed session's apps as committed) completes before a short deadline in
//     one transaction attempt and reports the earlier session removed;
//   - a second app binding to a third user's session (which reads that session's apps) completes
//     before a short deadline in one transaction attempt;
//   - reading several committed sessions' apps at once (GetUserSessionClientsByUserSessionIDs, which
//     opens no transaction of its own) returns their expected associations before a short deadline;
//   - once released, the held sign-in commits in one transaction attempt.
//
// Runs on SQL Server only: PostgreSQL never waits on uncommitted rows here, MySQL's FOR SHARE read
// of a session's apps can wait on an adjacent index key without cycling, and SQLite has one
// connection. Stays serial because it uses the package's shared database and secondDatabase.
func TestSessionReads_DoNotWaitOnAnotherUsersUncommittedSignIn(t *testing.T) {
	if dbType() != data.MSSQL {
		t.Skip("only SQL Server's locking READ COMMITTED scans past other users' uncommitted sign-in rows")
	}
	other := secondDatabase(t) // before anything is held: see secondDatabase for why

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	const stepDeadline = 3 * time.Second
	settings := &record.Settings{
		UserSessionIdleTimeoutInSeconds: 3600,
		UserSessionMaxLifetimeInSeconds: 86400,
		MaxUserSessionsPerUser:          100,
	}
	now := time.Now().UTC()

	userA := createTestUser(t)
	userB := createTestUser(t)
	userC := createTestUser(t)
	client1 := createTestClient(t)
	client2 := createTestClient(t)
	require.NoError(t, database.SetClientBackchannelLogout(ctx, nil, client1.ID, "https://client1.example/backchannel", false))

	deviceB := "concurrent-signin-device-b-" + fake.UUID()
	earlierB, removedInit, err := usersession.NewManager(database).StartNewUserSession(ctx, client1.ID, usersession.Authentication{
		UserID: userB.ID, AuthMethods: "pwd", ACRLevel: record.ACRLevel1,
		AuthTime: &now, Level1AuthTime: &now,
	}, userB.AuthStateGeneration, nil, usersession.Device{Identifier: deviceB, New: true}, "127.0.0.1", nil, settings)
	require.NoError(t, err)
	require.Empty(t, removedInit)

	sessionC := createTestUserSessionWithClient(t, userC.ID, client1.ID)

	heldDB := &holdAfterSignInInsertsDatabase{
		Database: database,
		held:     make(chan struct{}),
		release:  make(chan struct{}),
	}
	releaseHeld := sync.OnceFunc(func() { close(heldDB.release) })
	heldFinished := make(chan struct{})
	var heldErr error
	go func() {
		defer close(heldFinished)
		_, _, heldErr = usersession.NewManager(heldDB).StartNewUserSession(ctx, client1.ID, usersession.Authentication{
			UserID: userA.ID, AuthMethods: "pwd", ACRLevel: record.ACRLevel1,
			AuthTime: &now, Level1AuthTime: &now,
		}, userA.AuthStateGeneration, nil, usersession.Device{Identifier: "concurrent-signin-device-a-" + fake.UUID(), New: true}, "127.0.0.1", nil, settings)
	}()
	defer func() {
		releaseHeld()
		<-heldFinished
	}()

	select {
	case <-heldDB.held:
	case <-heldFinished:
		t.Fatalf("the held sign-in returned before inserting its session and app: %v", heldErr)
	case <-ctx.Done():
		t.Fatal("the held sign-in never reached its hold point")
	}

	// While user A holds its uncommitted session and app rows, user B signs in on the same device,
	// reading user B's sessions (GetUserSessionsByUserID) and the earlier still-valid session's
	// apps as committed (GetCommittedUserSessionClients).
	signInDB := &txAttemptCounter{Database: other}
	signInCtx, cancelSignIn := context.WithTimeout(ctx, stepDeadline)
	defer cancelSignIn()
	newB, removedB, err := usersession.NewManager(signInDB).StartNewUserSession(signInCtx, client1.ID, usersession.Authentication{
		UserID: userB.ID, AuthMethods: "pwd", ACRLevel: record.ACRLevel1,
		AuthTime: &now, Level1AuthTime: &now,
	}, userB.AuthStateGeneration, nil, usersession.Device{Identifier: deviceB, New: false}, "127.0.0.1", nil, settings)
	require.NoError(t, err, "another user's same-device sign-in must not wait on the held sign-in")
	require.NotNil(t, newB)
	require.Equal(t, int64(1), signInDB.attempts.Load(), "the same-device sign-in must finish in one transaction attempt")
	require.Len(t, removedB, 1, "the earlier same-device session must be reported removed")
	require.Equal(t, earlierB.ID, removedB[0].Session.ID)
	require.Equal(t, audit.DeletedUserSessionSameDevice, removedB[0].Reason)
	require.Len(t, removedB[0].LogoutDeliveries, 1)
	require.Equal(t, client1.ID, removedB[0].LogoutDeliveries[0].ClientID)

	// Still while user A holds its uncommitted rows, bind a second app to user C's session
	// (GetUserSessionClientsByUserSessionID).
	bindDB := &txAttemptCounter{Database: other}
	bindCtx, cancelBind := context.WithTimeout(ctx, stepDeadline)
	defer cancelBind()
	bumpedC, err := usersession.NewManager(bindDB).BumpUserSession(bindCtx, sessionC.SessionIdentifier, client2.ID, "", "", "")
	require.NoError(t, err, "binding a second app to another user's session must not wait on the held sign-in")
	require.NotNil(t, bumpedC)
	require.Equal(t, int64(1), bindDB.attempts.Load(), "the bind must finish in one transaction attempt")
	require.Len(t, bumpedC.Clients, 2)

	// Still while user A holds its uncommitted rows, read the apps of at least two distinct
	// committed sessions directly (GetUserSessionClientsByUserSessionIDs opens no transaction).
	batchCtx, cancelBatch := context.WithTimeout(ctx, stepDeadline)
	defer cancelBatch()
	gotClients, err := other.GetUserSessionClientsByUserSessionIDs(batchCtx, nil, []int64{newB.ID, sessionC.ID})
	require.NoError(t, err, "reading several sessions' apps must not wait on the held sign-in")
	bySession := make(map[int64][]int64, 2)
	for _, sc := range gotClients {
		bySession[sc.UserSessionID] = append(bySession[sc.UserSessionID], sc.ClientID)
	}
	require.Len(t, bySession, 2)
	require.ElementsMatch(t, []int64{client1.ID}, bySession[newB.ID])
	require.ElementsMatch(t, []int64{client1.ID, client2.ID}, bySession[sessionC.ID])

	// Release user A's held sign-in and verify it commits in one attempt.
	releaseHeld()
	<-heldFinished
	require.NoError(t, heldErr, "the held sign-in must commit once released")
	require.Equal(t, int64(1), heldDB.attempts.Load(), "the held sign-in must finish in one transaction attempt")
}

// sessionWriteRecorder is txAttemptCounter that also records whether the sign-in wrote its session.
type sessionWriteRecorder struct {
	txAttemptCounter
	wrote atomic.Bool
}

func (d *sessionWriteRecorder) CreateUserSession(ctx context.Context, tx *sql.Tx, userSession *record.UserSession) error {
	d.wrote.Store(true)
	return d.txAttemptCounter.CreateUserSession(ctx, tx, userSession)
}

// TestSignIn_OneUsersConcurrentSignInsTakeTurns holds one password sign-in open after its inserts
// and starts another of the same user. The second waits for the user's row before it writes, both
// commit in one transaction attempt, and the second counts the first's session against the cap.
//
// Without that wait each inserted its session and then read the user's sessions. On SQL Server under
// its default locking READ COMMITTED each read waited on the other's uncommitted row, and sign-ins of
// one user at the same moment rejoined the cycle on every rerun until their attempts ran out. On
// PostgreSQL and MySQL neither saw the other, and the user kept one session over the cap.
//
// SQLite's one connection cannot overlap two transactions. Serial, for the shared database handles.
func TestSignIn_OneUsersConcurrentSignInsTakeTurns(t *testing.T) {
	if dbType() == data.SQLite {
		t.Skip("SQLite runs on one connection, so two sign-ins cannot overlap")
	}
	other := secondDatabase(t) // before anything is held: see secondDatabase for why

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	settings := &record.Settings{
		UserSessionIdleTimeoutInSeconds: 3600,
		UserSessionMaxLifetimeInSeconds: 86400,
		MaxUserSessionsPerUser:          1,
	}
	now := time.Now().UTC()
	user := createTestUser(t)
	client := createTestClient(t)

	type signInOut struct {
		session *record.UserSession
		removed []usersession.Removal
		err     error
	}
	signIn := func(db data.Database) signInOut {
		session, removed, err := usersession.NewManager(db).StartNewUserSession(ctx, client.ID, usersession.Authentication{
			UserID: user.ID, AuthMethods: "pwd", ACRLevel: record.ACRLevel1,
			AuthTime: &now, Level1AuthTime: &now,
		}, user.AuthStateGeneration, nil, usersession.Device{Identifier: "same-user-sign-in-" + fake.UUID(), New: true}, "127.0.0.1", nil, settings)
		return signInOut{session: session, removed: removed, err: err}
	}

	firstDB := &holdAfterSignInInsertsDatabase{
		Database: database,
		held:     make(chan struct{}),
		release:  make(chan struct{}),
	}
	releaseFirst := sync.OnceFunc(func() { close(firstDB.release) })
	firstDone := make(chan signInOut, 1)
	go func() { firstDone <- signIn(firstDB) }()
	defer releaseFirst()

	select {
	case <-firstDB.held:
	case out := <-firstDone:
		t.Fatalf("the first sign-in returned before inserting its session and app: %v", out.err)
	case <-ctx.Done():
		t.Fatal("the first sign-in never reached its hold point")
	}

	// On SQL Server the sign-in's read of the user, before its transaction, is what waits: it meets
	// the same row lock.
	secondDB := &sessionWriteRecorder{txAttemptCounter: txAttemptCounter{Database: other}}
	second := goBlocked(t, "the same user's second sign-in", firstDB.heldTx, func(reached func()) signInOut {
		reached()
		return signIn(secondDB)
	})
	second.requireBlocked(t)
	require.False(t, secondDB.wrote.Load(), "the second sign-in must wait before it writes its session")

	releaseFirst()
	first := <-firstDone
	require.NoError(t, first.err)
	require.Empty(t, first.removed)
	require.Equal(t, int64(1), firstDB.attempts.Load(), "the first sign-in must finish in one transaction attempt")

	out := second.await(t)
	require.NoError(t, out.err)
	require.Equal(t, int64(1), secondDB.attempts.Load(), "the second sign-in must finish in one transaction attempt")
	require.Len(t, out.removed, 1, "the second sign-in must count the session the first committed")
	require.Equal(t, first.session.ID, out.removed[0].Session.ID)
	require.Equal(t, audit.DeletedUserSessionSessionCap, out.removed[0].Reason)
}
