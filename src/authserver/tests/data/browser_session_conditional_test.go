package datatests

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The conditional pair of #579: an update and a delete of a browser session that take effect only
// while the row's data is the value a fresh read returned. Only a real engine shows that the
// comparison is exact on its text type and collation, which is the whole of the condition.

func loadBrowserSession(t *testing.T, owner, hash string, now time.Time) string {
	t.Helper()
	loaded, err := database.GetBrowserSessionByOwnerAndSessionIDHash(context.Background(), nil, owner, hash, now)
	require.NoError(t, err)
	require.NotNil(t, loaded, "the session must still be there")
	return loaded.Data
}

func TestBrowserSession_UpdateIfUnchangedWritesWhileTheDataIsTheOneRead(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Microsecond)
	bs := createTestBrowserSession(t, ownerAuthServer, now, time.Hour)

	moved, err := database.UpdateBrowserSessionDataIfUnchanged(context.Background(), nil, bs.Owner, bs.SessionIDHash,
		bs.Data, "new contents", now.Add(time.Minute), now.Add(3*time.Hour))
	require.NoError(t, err)
	assert.True(t, moved, "an unchanged live row transitions")

	loaded, err := database.GetBrowserSessionByOwnerAndSessionIDHash(context.Background(), nil, bs.Owner, bs.SessionIDHash, now)
	require.NoError(t, err)
	require.NotNil(t, loaded)
	assert.Equal(t, "new contents", loaded.Data)
	assert.WithinDuration(t, now.Add(time.Minute), loaded.LastAccessed, time.Second)
	assert.WithinDuration(t, now.Add(3*time.Hour), loaded.ExpiresAt, time.Second)
}

// The session's largest real contents are about 13 KB, so the condition has to hold past any
// short-string comparison an engine might special-case.
func TestBrowserSession_UpdateIfUnchangedComparesLargeData(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Microsecond)
	bs := newBrowserSession(ownerAuthServer, now, time.Hour)
	bs.Data = strings.Repeat("x", 64*1024)
	require.NoError(t, database.CreateBrowserSession(context.Background(), nil, bs))

	almost := strings.Repeat("x", 64*1024-1) + "y"
	moved, err := database.UpdateBrowserSessionDataIfUnchanged(context.Background(), nil, bs.Owner, bs.SessionIDHash,
		almost, "lost", now, now.Add(time.Hour))
	require.NoError(t, err)
	assert.False(t, moved, "data differing in its last character is not the data read")

	moved, err = database.UpdateBrowserSessionDataIfUnchanged(context.Background(), nil, bs.Owner, bs.SessionIDHash,
		bs.Data, "won", now, now.Add(time.Hour))
	require.NoError(t, err)
	assert.True(t, moved)
	assert.Equal(t, "won", loadBrowserSession(t, bs.Owner, bs.SessionIDHash, now))
}

func TestBrowserSession_UpdateIfUnchangedAfterAnotherWriteWritesNothing(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Microsecond)
	bs := createTestBrowserSession(t, ownerAuthServer, now, time.Hour)

	moved, err := database.UpdateBrowserSessionData(context.Background(), nil, bs.Owner, bs.SessionIDHash,
		"another request's", now, now.Add(2*time.Hour))
	require.NoError(t, err)
	require.True(t, moved)

	moved, err = database.UpdateBrowserSessionDataIfUnchanged(context.Background(), nil, bs.Owner, bs.SessionIDHash,
		bs.Data, "stale write", now.Add(time.Minute), now.Add(5*time.Hour))
	require.NoError(t, err)
	assert.False(t, moved, "a row written since the read does not transition")

	loaded, err := database.GetBrowserSessionByOwnerAndSessionIDHash(context.Background(), nil, bs.Owner, bs.SessionIDHash, now)
	require.NoError(t, err)
	require.NotNil(t, loaded)
	assert.Equal(t, "another request's", loaded.Data)
	assert.WithinDuration(t, now.Add(2*time.Hour), loaded.ExpiresAt, time.Second, "the refused write did not move the deadline")
}

// Equality is exact on every engine: the column's collation is case and accent sensitive on MySQL
// and SQL Server, deterministic on PostgreSQL and BINARY on SQLite. The sealed value is
// base64url, where case carries the bits.
func TestBrowserSession_UpdateIfUnchangedIsCaseSensitive(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Microsecond)
	bs := newBrowserSession(ownerAuthServer, now, time.Hour)
	bs.Data = "AbCdEf-_0123"
	require.NoError(t, database.CreateBrowserSession(context.Background(), nil, bs))

	moved, err := database.UpdateBrowserSessionDataIfUnchanged(context.Background(), nil, bs.Owner, bs.SessionIDHash,
		"abcdef-_0123", "lost", now, now.Add(time.Hour))
	require.NoError(t, err)
	assert.False(t, moved, "data differing only in case is not the data read")
	assert.Equal(t, "AbCdEf-_0123", loadBrowserSession(t, bs.Owner, bs.SessionIDHash, now))
}

// A touch moves the timestamps and not the data, so it never makes a conditional write lose.
func TestBrowserSession_UpdateIfUnchangedAfterATouchStillWrites(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Microsecond)
	bs := createTestBrowserSession(t, ownerAuthServer, now, time.Hour)

	touched, err := database.TouchBrowserSession(context.Background(), nil, bs.Owner, bs.SessionIDHash,
		now.Add(time.Minute), now.Add(2*time.Hour))
	require.NoError(t, err)
	require.True(t, touched)

	moved, err := database.UpdateBrowserSessionDataIfUnchanged(context.Background(), nil, bs.Owner, bs.SessionIDHash,
		bs.Data, "new contents", now.Add(2*time.Minute), now.Add(3*time.Hour))
	require.NoError(t, err)
	assert.True(t, moved)
	assert.Equal(t, "new contents", loadBrowserSession(t, bs.Owner, bs.SessionIDHash, now))
}

func TestBrowserSession_UpdateIfUnchangedOfAGoneRowWritesNothing(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Microsecond)

	t.Run("absent", func(t *testing.T) {
		moved, err := database.UpdateBrowserSessionDataIfUnchanged(context.Background(), nil, ownerAuthServer,
			sha256Hex("no such session"), "x", "y", now, now.Add(time.Hour))
		require.NoError(t, err)
		assert.False(t, moved)
	})

	t.Run("expired", func(t *testing.T) {
		bs := createTestBrowserSession(t, ownerAuthServer, now.Add(-2*time.Hour), time.Hour)

		moved, err := database.UpdateBrowserSessionDataIfUnchanged(context.Background(), nil, bs.Owner, bs.SessionIDHash,
			bs.Data, "revived", now, now.Add(time.Hour))
		require.NoError(t, err)
		assert.False(t, moved, "an expired row is no such session, unchanged or not")

		after, err := database.GetBrowserSessionByOwnerAndSessionIDHash(context.Background(), nil, bs.Owner, bs.SessionIDHash, now)
		require.NoError(t, err)
		assert.Nil(t, after, "the refused write did not touch the row back to life")
	})

	t.Run("another owner's", func(t *testing.T) {
		bs := createTestBrowserSession(t, ownerAdminConsole, now, time.Hour)

		moved, err := database.UpdateBrowserSessionDataIfUnchanged(context.Background(), nil, ownerAuthServer, bs.SessionIDHash,
			bs.Data, "crossed over", now, now.Add(time.Hour))
		require.NoError(t, err)
		assert.False(t, moved)
		assert.Equal(t, bs.Data, loadBrowserSession(t, ownerAdminConsole, bs.SessionIDHash, now))
	})
}

func TestBrowserSession_DeleteIfUnchangedRemovesTheRowRead(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Microsecond)
	bs := createTestBrowserSession(t, ownerAuthServer, now, time.Hour)

	deleted, err := database.DeleteBrowserSessionIfUnchanged(context.Background(), nil, bs.Owner, bs.SessionIDHash, bs.Data, now)
	require.NoError(t, err)
	assert.True(t, deleted)

	after, err := database.GetBrowserSessionByOwnerAndSessionIDHash(context.Background(), nil, bs.Owner, bs.SessionIDHash, now)
	require.NoError(t, err)
	assert.Nil(t, after)
}

func TestBrowserSession_DeleteIfUnchangedAfterAnotherWriteKeepsTheRow(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Microsecond)
	bs := createTestBrowserSession(t, ownerAuthServer, now, time.Hour)

	moved, err := database.UpdateBrowserSessionData(context.Background(), nil, bs.Owner, bs.SessionIDHash,
		"another request's", now, now.Add(time.Hour))
	require.NoError(t, err)
	require.True(t, moved)

	deleted, err := database.DeleteBrowserSessionIfUnchanged(context.Background(), nil, bs.Owner, bs.SessionIDHash, bs.Data, now)
	require.NoError(t, err)
	assert.False(t, deleted)
	assert.Equal(t, "another request's", loadBrowserSession(t, bs.Owner, bs.SessionIDHash, now))
}

func TestBrowserSession_DeleteIfUnchangedOfAGoneRowReportsNothingRemoved(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Microsecond)

	t.Run("absent", func(t *testing.T) {
		deleted, err := database.DeleteBrowserSessionIfUnchanged(context.Background(), nil, ownerAuthServer,
			sha256Hex("no such session"), "x", now)
		require.NoError(t, err)
		assert.False(t, deleted)
	})

	t.Run("expired", func(t *testing.T) {
		bs := createTestBrowserSession(t, ownerAuthServer, now.Add(-2*time.Hour), time.Hour)

		deleted, err := database.DeleteBrowserSessionIfUnchanged(context.Background(), nil, bs.Owner, bs.SessionIDHash, bs.Data, now)
		require.NoError(t, err)
		assert.False(t, deleted, "an expired row is no such session to rotate away")
	})

	t.Run("another owner's", func(t *testing.T) {
		bs := createTestBrowserSession(t, ownerAdminConsole, now, time.Hour)

		deleted, err := database.DeleteBrowserSessionIfUnchanged(context.Background(), nil, ownerAuthServer, bs.SessionIDHash, bs.Data, now)
		require.NoError(t, err)
		assert.False(t, deleted)
		assert.Equal(t, bs.Data, loadBrowserSession(t, ownerAdminConsole, bs.SessionIDHash, now))
	})
}

func TestBrowserSession_ConditionalStorageFailuresAreErrors(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Microsecond)
	existing := createTestBrowserSession(t, ownerAuthServer, now, time.Hour)

	deadTx := func(t *testing.T) *sql.Tx {
		t.Helper()
		tx, err := database.BeginTransaction(context.Background())
		require.NoError(t, err, "BeginTransaction")
		require.NoError(t, database.RollbackTransaction(context.Background(), tx), "RollbackTransaction")
		return tx
	}

	moved, err := database.UpdateBrowserSessionDataIfUnchanged(context.Background(), deadTx(t), existing.Owner,
		existing.SessionIDHash, existing.Data, "x", now, now.Add(time.Hour))
	require.Error(t, err)
	assert.False(t, moved, "a failed statement must not report a transition")

	deleted, err := database.DeleteBrowserSessionIfUnchanged(context.Background(), deadTx(t), existing.Owner,
		existing.SessionIDHash, existing.Data, now)
	require.Error(t, err)
	assert.False(t, deleted)

	assert.Equal(t, existing.Data, loadBrowserSession(t, existing.Owner, existing.SessionIDHash, now),
		"neither failed statement did its work anyway")
}

func TestBrowserSession_ConditionalEmptyKeyPartsAreRefused(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Microsecond)
	hash := sha256Hex("some session")

	moved, err := database.UpdateBrowserSessionDataIfUnchanged(context.Background(), nil, "", hash, "x", "y", now, now.Add(time.Hour))
	require.Error(t, err)
	assert.False(t, moved)
	moved, err = database.UpdateBrowserSessionDataIfUnchanged(context.Background(), nil, ownerAuthServer, "", "x", "y", now, now.Add(time.Hour))
	require.Error(t, err)
	assert.False(t, moved)

	deleted, err := database.DeleteBrowserSessionIfUnchanged(context.Background(), nil, "", hash, "x", now)
	require.Error(t, err)
	assert.False(t, deleted)
	deleted, err = database.DeleteBrowserSessionIfUnchanged(context.Background(), nil, ownerAuthServer, "", "x", now)
	require.Error(t, err)
	assert.False(t, deleted)
}

func TestBrowserSession_ConditionalEnlistsInTheCallersTransaction(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Microsecond)

	t.Run("UpdateBrowserSessionDataIfUnchanged", func(t *testing.T) {
		bs := createTestBrowserSession(t, ownerAuthServer, now, time.Hour)

		tx, err := database.BeginTransaction(context.Background())
		require.NoError(t, err, "BeginTransaction")
		// A failure below must not leave the transaction holding SQLite's one connection.
		defer func() { _ = database.RollbackTransaction(context.Background(), tx) }()
		moved, err := database.UpdateBrowserSessionDataIfUnchanged(context.Background(), tx, bs.Owner, bs.SessionIDHash,
			bs.Data, "rewritten", now, now.Add(2*time.Hour))
		require.NoError(t, err)
		require.True(t, moved)
		require.NoError(t, database.RollbackTransaction(context.Background(), tx), "RollbackTransaction")

		assert.Equal(t, bs.Data, loadBrowserSession(t, bs.Owner, bs.SessionIDHash, now),
			"a rolled back transaction must leave the contents where they were")
	})

	t.Run("DeleteBrowserSessionIfUnchanged", func(t *testing.T) {
		bs := createTestBrowserSession(t, ownerAuthServer, now, time.Hour)

		tx, err := database.BeginTransaction(context.Background())
		require.NoError(t, err, "BeginTransaction")
		defer func() { _ = database.RollbackTransaction(context.Background(), tx) }()
		deleted, err := database.DeleteBrowserSessionIfUnchanged(context.Background(), tx, bs.Owner, bs.SessionIDHash, bs.Data, now)
		require.NoError(t, err)
		require.True(t, deleted)
		require.NoError(t, database.RollbackTransaction(context.Background(), tx), "RollbackTransaction")

		assert.Equal(t, bs.Data, loadBrowserSession(t, bs.Owner, bs.SessionIDHash, now),
			"a rolled back delete must leave the row in place")
	})
}

// Tabs of one browser read its session while another rotates it, which removes the row. On SQL Server
// the two deadlock: the read holds the row's index entry and waits for the row, which the delete holds
// while it waits for the entry. Neither has a transaction for a caller to rerun, so the data layer
// reruns the statement, and nobody sees an error: each read finds the session or none, and the
// removal always lands.
//
// The other engines' reads wait for no writer. Before the rerun, one round in four failed here. Serial,
// for the shared database handle.
func TestBrowserSession_ReadsDoNotDeadlockWithARemoval(t *testing.T) {
	if dbType() != data.MSSQL {
		t.Skip("only SQL Server's reads wait for a writer")
	}
	const rounds, readers, readsEach = 40, 6, 4
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Microsecond)
	for range rounds {
		bs := createTestBrowserSession(t, ownerAuthServer, now, time.Hour)
		var removed bool
		var removeErr error
		readErrs := make([]error, readers)
		start := make(chan struct{})
		var wg sync.WaitGroup
		for reader := range readers {
			wg.Go(func() {
				<-start
				for range readsEach {
					found, err := database.GetBrowserSessionByOwnerAndSessionIDHash(ctx, nil, bs.Owner, bs.SessionIDHash, now)
					if err == nil && found != nil && found.ID != bs.ID {
						err = fmt.Errorf("read browser session %d, not %d", found.ID, bs.ID)
					}
					readErrs[reader] = errors.Join(readErrs[reader], err)
				}
			})
		}
		wg.Go(func() {
			<-start
			removed, removeErr = database.DeleteBrowserSessionIfUnchanged(ctx, nil, bs.Owner, bs.SessionIDHash, bs.Data, now)
		})
		close(start)
		wg.Wait()
		require.NoError(t, errors.Join(readErrs...))
		require.NoError(t, removeErr)
		require.True(t, removed, "nothing else writes the row, so the removal lands")
	}
}
