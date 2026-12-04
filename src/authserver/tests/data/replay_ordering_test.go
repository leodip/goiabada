package datatests

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/revocation"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestLockOrder_ReplayResponseAgainstTermination verifies that the response to a reused
// authorization code and an explicit session termination coexist cleanly on every engine when two
// transactions overlap (#949 decision 7).
//
// The replay response revokes only the replayed code's grant and takes no session row: it records
// that grant's family revoked and then revokes its tokens, the order a session's termination also
// writes them in after deleting the session row. Without the session row, both can read the
// family's record absent and collide on its key; each operation's shipping transaction boundary
// (RunInTransactionRetryingConflict) answers that collision by rerunning the loser.
//
// In each ordering, one operation is held open on a transaction to fix the overlap and the other
// runs through its shipping *Tx boundary, retry included, never as a bare call on a transaction
// the test opened. Both orders must finish without error, leaving the grant revoked, its family
// recorded and the session gone.
func TestLockOrder_ReplayResponseAgainstTermination(t *testing.T) {
	// On MySQL, PostgreSQL and SQL Server, use a second pool so the two transactions genuinely
	// overlap inside the engine and exercise the unique-key collision and retry. On SQLite,
	// sqlitedb.Pool() pins MaxOpenConns(1), so a deployment never runs overlapping transactions on
	// separate connections (a second connection starting with a read fails read-to-write upgrade
	// immediately with SQLITE_BUSY); using the same handle mirrors production's pool serialization.
	otherHandle := func(t *testing.T) data.Database {
		t.Helper()
		if dbType() == data.SQLite {
			return database
		}
		return secondDatabase(t)
	}

	t.Run("the replay goes first and the termination runs through its transaction boundary", func(t *testing.T) {
		other := otherHandle(t)

		client := createTestClient(t)
		user := createTestUser(t)
		session := createTestUserSession(t, user.ID)
		code := createTestCodeInSession(t, client.ID, user.ID, session.SessionIdentifier)
		token := createFamilyTokenOfCode(t, client.ID, user.ID, code.ID, session.SessionIdentifier)

		tx, err := database.BeginTransaction(context.Background())
		require.NoError(t, err, "opening the replay's transaction")
		defer func() { _ = database.RollbackTransaction(context.Background(), tx) }()

		result, err := revocation.RevokeOnAuthCodeReuse(context.Background(), database, tx, code)
		require.NoError(t, err, "the replay response on a grant nothing else has touched yet")
		assert.Equal(t, []string{token.RefreshTokenJTI}, result.RevokedRefreshTokenJTIs,
			"the replay revokes the grant's token")

		// The shipping termination, on the other handle, arriving while the replay holds the
		// uncommitted family record and token row.
		termination := goBlocked(t, "the termination", tx, func(reached func()) error {
			reached()
			_, termErr := revocation.TerminateUserSessionTx(context.Background(), other, session, false)
			return termErr
		})

		termination.requireBlocked(t)
		termination.requireStillWaiting(t)
		require.NoError(t, database.CommitTransaction(context.Background(), tx), "committing the replay")

		require.NoError(t, termination.await(t),
			"the termination must finish without error once retried through its transaction boundary")

		assertCodeRevoked(t, code.ID, true, "the code of the terminated session")
		assertTokenRevoked(t, token.ID, true, "the token the replay revoked")
		recorded, err := database.IsRefreshTokenFamilyRevoked(context.Background(), nil, token.FirstRefreshTokenJTI)
		require.NoError(t, err)
		assert.True(t, recorded, "the grant's family must be recorded revoked")
		assertSessionGone(t, session.ID, "the terminated session")
	})

	t.Run("the termination goes first and the replay runs through its transaction boundary", func(t *testing.T) {
		other := otherHandle(t)

		client := createTestClient(t)
		user := createTestUser(t)
		session := createTestUserSession(t, user.ID)
		code := createTestCodeInSession(t, client.ID, user.ID, session.SessionIdentifier)
		token := createFamilyTokenOfCode(t, client.ID, user.ID, code.ID, session.SessionIdentifier)

		tx, err := database.BeginTransaction(context.Background())
		require.NoError(t, err, "opening the termination's transaction")
		defer func() { _ = database.RollbackTransaction(context.Background(), tx) }()

		require.NoError(t, terminationStatements(database, tx, session),
			"the termination's statements on a session nothing else has touched yet")

		type replayOutcome struct {
			result revocation.AuthCodeReuseResult
			err    error
		}
		// The shipping replay response, on the other handle, through RevokeOnAuthCodeReuseTx so
		// its conflict retry is part of what is measured (#949 decision 7).
		replay := goBlocked(t, "the replay response", tx, func(reached func()) replayOutcome {
			reached()
			result, replayErr := revocation.RevokeOnAuthCodeReuseTx(context.Background(), other, code)
			return replayOutcome{result: result, err: replayErr}
		})

		replay.requireBlocked(t)
		replay.requireStillWaiting(t)
		require.NoError(t, database.CommitTransaction(context.Background(), tx), "committing the termination")

		outcome := replay.await(t)
		require.NoError(t, outcome.err,
			"the replay must finish without error once retried through its transaction boundary")

		require.NotNil(t, outcome.result.RevokedRefreshTokenJTIs)
		assert.Empty(t, outcome.result.RevokedRefreshTokenJTIs,
			"after waiting or retrying, the replay sees the token the termination already revoked")

		assertCodeRevoked(t, code.ID, true, "the code the termination revoked")
		assertTokenRevoked(t, token.ID, true, "the token the termination revoked")
		recorded, err := database.IsRefreshTokenFamilyRevoked(context.Background(), nil, token.FirstRefreshTokenJTI)
		require.NoError(t, err)
		assert.True(t, recorded, "the grant's family must be recorded revoked")
		assertSessionGone(t, session.ID, "the terminated session")
	})
}

// createFamilyTokenOfCode creates a refresh token descending from codeID with FirstRefreshTokenJTI
// set as issuance writes it, so both RevokeOnAuthCodeReuse and TerminateUserSessionTx write the
// family's revocation record and exercise the unique-key collision path.
func createFamilyTokenOfCode(t *testing.T, clientID, userID, codeID int64, sessionIdentifier string) *record.RefreshToken {
	t.Helper()
	jti := fake.UUID()
	token := &record.RefreshToken{
		CodeID:               sql.NullInt64{Int64: codeID, Valid: true},
		UserID:               sql.NullInt64{Int64: userID, Valid: true},
		ClientID:             sql.NullInt64{Int64: clientID, Valid: true},
		RefreshTokenJTI:      jti,
		FirstRefreshTokenJTI: jti,
		SessionIdentifier:    sessionIdentifier,
		RefreshTokenType:     "Refresh",
		Scope:                "openid profile",
		IssuedAt:             sql.NullTime{Time: time.Now().UTC().Truncate(time.Microsecond), Valid: true},
		ExpiresAt:            sql.NullTime{Time: time.Now().UTC().Add(time.Hour).Truncate(time.Microsecond), Valid: true},
		MaxLifetime:          sql.NullTime{Time: time.Now().UTC().Add(24 * time.Hour).Truncate(time.Microsecond), Valid: true},
	}
	require.NoError(t, database.CreateRefreshToken(context.Background(), nil, token))
	return token
}

// assertSessionGone reloads a session row and requires it to be absent.
func assertSessionGone(t *testing.T, sessionID int64, what string) {
	t.Helper()
	assertSessionGoneOn(t, database, sessionID, what)
}
