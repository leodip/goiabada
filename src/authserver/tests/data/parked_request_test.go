package datatests

import (
	"context"
	"database/sql"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/parkedrequest"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The parked request's four methods (#246, #437, #948), against the real engines.
//
// The reason this tier owns them. The read carries `endpoint = ?` and `expires_at > now` terms
// that decide, in the engine, whether a request is still consumable by the endpoint that parked it.
// The claim is the one-winner arbiter that makes a handle single use, and its bool means "THIS
// statement deleted the row", which four engines that disagree about what RowsAffected counts can
// only answer for themselves. The request form is an unbounded text column, which a mock cannot
// show holds what a request can carry. And where competing consumers wait — at the DELETE on MySQL
// and PostgreSQL, and at the locking read on SQL Server without deadlocking (#890) — is a claim
// about the engine's row locks.
//
// Run per dialect via: ./run-tests.sh --type data --db <sqlite|mysql|postgres|mssql>

// newParkedRequest builds an unsaved parked request with a fresh handle. `now` fixes the deadline
// so nothing here depends on the wall clock.
func newParkedRequest(endpoint parkedrequest.Endpoint, now time.Time, ttl time.Duration) *record.ParkedRequest {
	handle := fake.UUID() + fake.UUID()
	return &record.ParkedRequest{
		Endpoint:    string(endpoint),
		Handle:      handle,
		HandleHash:  sha256Hex(handle),
		RequestForm: url.Values{"client_id": {"client-" + fake.UUID()}, "state": {"s"}}.Encode(),
		ExpiresAt:   now.Add(ttl),
	}
}

func createTestParkedRequest(t *testing.T, endpoint parkedrequest.Endpoint, now time.Time, ttl time.Duration) *record.ParkedRequest {
	t.Helper()
	pr := newParkedRequest(endpoint, now, ttl)
	require.NoError(t, database.CreateParkedRequest(context.Background(), nil, pr), "CreateParkedRequest")
	require.NotZero(t, pr.ID, "CreateParkedRequest must report the id it inserted")
	return pr
}

// parkedRequestExists reads the row's presence straight from the table, so an assertion about
// a claim or a sweep does not go through the read whose predicate is also under test.
func parkedRequestExists(t *testing.T, id int64) bool {
	t.Helper()
	var n int
	// The id is inlined rather than bound, so this one query needs no per-engine placeholder
	// syntax. It is an int64 the insert returned, not caller input.
	require.NoError(t, rawSQLHandle(t).QueryRow(
		fmt.Sprintf("SELECT COUNT(*) FROM parked_requests WHERE id = %d", id)).Scan(&n))
	return n > 0
}

// The form round-trips whole at a size a bounded column would refuse. The merged query and body
// can exceed MySQL's TEXT ceiling of 65,535 bytes while every parameter respects the bounds
// /auth/authorize applies (65,955 bytes was measured through the real body limit), so the column is
// LONGTEXT there, TEXT on PostgreSQL and SQLite, NVARCHAR(MAX) on SQL Server. A bound on it would
// refuse a request the endpoint accepts.
func TestParkedRequest_CreateAndLoad(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Microsecond)

	pr := newParkedRequest(parkedrequest.EndpointAuthorize, now, parkedrequest.Lifetime)
	// Past the TEXT ceiling on every engine that has one, and multi-byte, so a column that is wide
	// in characters but narrow in bytes, or a connection charset that mangles, would show.
	pr.RequestForm = url.Values{
		"client_id":     {"c"},
		"id_token_hint": {strings.Repeat("aé€😀", 20000)},
		"state":         {"one", "two"},
	}.Encode()
	require.Greater(t, len(pr.RequestForm), 65535, "the fixture must exceed MySQL's TEXT ceiling")

	require.NoError(t, database.CreateParkedRequest(context.Background(), nil, pr), "CreateParkedRequest")
	require.NotZero(t, pr.ID)

	loaded, err := database.GetParkedRequestByEndpointAndHandleHash(context.Background(), nil, pr.Endpoint, pr.HandleHash, now)
	require.NoError(t, err, "GetParkedRequestByEndpointAndHandleHash")
	require.NotNil(t, loaded, "a live request must be found")

	assert.Equal(t, pr.ID, loaded.ID)
	assert.Equal(t, pr.Endpoint, loaded.Endpoint)
	assert.Equal(t, pr.HandleHash, loaded.HandleHash)
	assert.Equal(t, pr.RequestForm, loaded.RequestForm, "the form must round-trip whole, past 64 KiB")
	assert.WithinDuration(t, pr.ExpiresAt, loaded.ExpiresAt, time.Second)
	assert.True(t, loaded.CreatedAt.Valid, "created_at is stamped by the insert")
	assert.True(t, loaded.UpdatedAt.Valid, "updated_at is stamped by the insert")

	// A hash no row carries is nil and no error: "there is no such request" and "I could not ask"
	// are different answers, and only the first is a refusal the browser can act on.
	missing, err := database.GetParkedRequestByEndpointAndHandleHash(context.Background(), nil, pr.Endpoint, sha256Hex("nobody"), now)
	require.NoError(t, err, "an absent request is not an error")
	assert.Nil(t, missing)
}

// A row stored for one endpoint is not found by another (#948 decision 2). Both directions are
// checked, and looking up under the wrong endpoint leaves the row intact for its own endpoint.
func TestParkedRequest_ARowStoredForOneEndpointIsNotFoundByAnother(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Microsecond)

	for _, tc := range []struct {
		name  string
		owner parkedrequest.Endpoint
		other parkedrequest.Endpoint
	}{
		{"authorize row read by logout", parkedrequest.EndpointAuthorize, parkedrequest.EndpointLogout},
		{"logout row read by authorize", parkedrequest.EndpointLogout, parkedrequest.EndpointAuthorize},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pr := createTestParkedRequest(t, tc.owner, now, time.Hour)

			wrongEndpoint, err := database.GetParkedRequestByEndpointAndHandleHash(context.Background(), nil, string(tc.other), pr.HandleHash, now)
			require.NoError(t, err)
			assert.Nil(t, wrongEndpoint, "a handle issued by %s must not be found by %s", tc.owner, tc.other)

			rightEndpoint, err := database.GetParkedRequestByEndpointAndHandleHash(context.Background(), nil, string(tc.owner), pr.HandleHash, now)
			require.NoError(t, err)
			require.NotNil(t, rightEndpoint, "the row must still be found by its own endpoint")
			assert.Equal(t, pr.ID, rightEndpoint.ID)
			assert.Equal(t, string(tc.owner), rightEndpoint.Endpoint)
		})
	}
}

// The column holds the digest and never the handle: the model tags Handle `db:"-"`, so the
// plaintext has a field a caller can carry it in and no column it can reach. Read column by column
// rather than through the model, because the claim is about the row.
func TestParkedRequest_ColumnHoldsTheHashAndNeverTheHandle(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Microsecond)
	pr := createTestParkedRequest(t, parkedrequest.EndpointAuthorize, now, time.Hour)
	require.NotEmpty(t, pr.Handle, "the test must have set a plaintext handle to look for")

	var endpoint, hash, form string
	require.NoError(t, rawSQLHandle(t).QueryRow(
		fmt.Sprintf("SELECT endpoint, handle_hash, request_form FROM parked_requests WHERE id = %d", pr.ID)).Scan(&endpoint, &hash, &form))

	assert.Equal(t, string(parkedrequest.EndpointAuthorize), endpoint)
	assert.Equal(t, sha256Hex(pr.Handle), hash, "the column holds the digest of the handle")
	assert.NotContains(t, hash, pr.Handle)
	assert.NotContains(t, form, pr.Handle)

	loaded, err := database.GetParkedRequestByEndpointAndHandleHash(context.Background(), nil, pr.Endpoint, pr.HandleHash, now)
	require.NoError(t, err)
	require.NotNil(t, loaded)
	assert.Empty(t, loaded.Handle, "a loaded request has no plaintext handle to give")
}

// expires_at > now is decided in the engine, so an expired request reads as absent whether or not
// the sweep has reached it. The boundary is strict: a request whose deadline is `now` is expired.
func TestParkedRequest_ExpiryIsDecidedByTheRead(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Microsecond)
	pr := createTestParkedRequest(t, parkedrequest.EndpointAuthorize, now, time.Minute)

	cases := []struct {
		name  string
		at    time.Time
		found bool
	}{
		{"a microsecond before the deadline", pr.ExpiresAt.Add(-time.Microsecond), true},
		{"exactly at the deadline", pr.ExpiresAt, false},
		{"a microsecond after the deadline", pr.ExpiresAt.Add(time.Microsecond), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			loaded, err := database.GetParkedRequestByEndpointAndHandleHash(context.Background(), nil, pr.Endpoint, pr.HandleHash, tc.at)
			require.NoError(t, err)
			if tc.found {
				require.NotNil(t, loaded)
				assert.Equal(t, pr.ID, loaded.ID)
			} else {
				assert.Nil(t, loaded, "an expired request must read as absent")
			}
		})
	}
	assert.True(t, parkedRequestExists(t, pr.ID), "the row is still there: expiry is the read's rule, the sweep's job is disk")
}

// Both the handle's digest and the endpoint name are compared as exactly what they are. The
// columns are pinned case-sensitive, and SQL Server additionally pads for `=` under every
// collation, so a value with trailing spaces would find the row of the one without; the data layer
// compares the row it got back against both values it was asked for.
func TestParkedRequest_TheLookupComparesTheHashAndEndpointExactly(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Microsecond)
	pr := createTestParkedRequest(t, parkedrequest.EndpointAuthorize, now, time.Hour)

	for name, hash := range map[string]string{
		"hash upper case":     strings.ToUpper(pr.HandleHash),
		"hash trailing space": pr.HandleHash + " ",
		"hash leading space":  " " + pr.HandleHash,
	} {
		t.Run(name, func(t *testing.T) {
			require.NotEqual(t, pr.HandleHash, hash)
			loaded, err := database.GetParkedRequestByEndpointAndHandleHash(context.Background(), nil, pr.Endpoint, hash, now)
			require.NoError(t, err)
			assert.Nil(t, loaded, "a different spelling of the hash must not find the row")
		})
	}

	for name, endpoint := range map[string]string{
		"endpoint upper case":     strings.ToUpper(pr.Endpoint),
		"endpoint trailing space": pr.Endpoint + " ",
		"endpoint leading space":  " " + pr.Endpoint,
	} {
		t.Run(name, func(t *testing.T) {
			require.NotEqual(t, pr.Endpoint, endpoint)
			loaded, err := database.GetParkedRequestByEndpointAndHandleHash(context.Background(), nil, endpoint, pr.HandleHash, now)
			require.NoError(t, err)
			assert.Nil(t, loaded, "a different spelling of the endpoint must not find the row")
		})
	}
}

func TestParkedRequest_RefusesWhatCannotBeKeyed(t *testing.T) {
	now := time.Now().UTC()

	err := database.CreateParkedRequest(context.Background(), nil, &record.ParkedRequest{
		HandleHash: sha256Hex("x"), RequestForm: "a=b", ExpiresAt: now.Add(time.Hour),
	})
	require.Error(t, err, "an empty endpoint names no owner for the row")

	err = database.CreateParkedRequest(context.Background(), nil, &record.ParkedRequest{
		Endpoint: string(parkedrequest.EndpointAuthorize), RequestForm: "a=b", ExpiresAt: now.Add(time.Hour),
	})
	require.Error(t, err, "an empty handle hash names no row")

	err = database.CreateParkedRequest(context.Background(), nil, &record.ParkedRequest{
		Endpoint: string(parkedrequest.EndpointAuthorize), HandleHash: sha256Hex("x"), RequestForm: "a=b",
	})
	require.Error(t, err, "a request that never expires is a row nothing would ever sweep")

	_, err = database.GetParkedRequestByEndpointAndHandleHash(context.Background(), nil, "", sha256Hex("x"), now)
	require.Error(t, err, "an empty endpoint is a caller bug")

	_, err = database.GetParkedRequestByEndpointAndHandleHash(context.Background(), nil, string(parkedrequest.EndpointAuthorize), "", now)
	require.Error(t, err, "an empty hash is a caller bug, not a filter that matches every row")

	_, err = database.ClaimParkedRequest(context.Background(), nil, 0)
	assert.Error(t, err)
}

func TestParkedRequest_TheHandleHashIsUnique(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Microsecond)
	first := createTestParkedRequest(t, parkedrequest.EndpointAuthorize, now, time.Hour)

	for _, endpoint := range []parkedrequest.Endpoint{parkedrequest.EndpointAuthorize, parkedrequest.EndpointLogout} {
		t.Run(string(endpoint), func(t *testing.T) {
			duplicate := newParkedRequest(endpoint, now, time.Hour)
			duplicate.HandleHash = first.HandleHash
			err := database.CreateParkedRequest(context.Background(), nil, duplicate)

			require.Error(t, err, "two rows for one handle would let one link run two requests")
			require.ErrorIs(t, err, data.ErrUniqueViolation, "and the engine's refusal must reach the caller classified: %v", err)
			assert.Zero(t, duplicate.ID, "a refused insert reports no id")
			assert.False(t, duplicate.CreatedAt.Valid, "and leaves the model as it found it")
		})
	}
}

// The claim is the one-winner arbiter: only the call that deleted the row is told so, on every
// engine, whatever the engine's RowsAffected counts elsewhere. Run in sequence this is what the
// second of two consumers sees on any engine, and it is the whole of the arbiter on SQLite, whose
// single connection cannot overlap them.
func TestParkedRequest_OnlyTheFirstClaimWins(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Microsecond)
	pr := createTestParkedRequest(t, parkedrequest.EndpointAuthorize, now, time.Hour)

	first, err := database.ClaimParkedRequest(context.Background(), nil, pr.ID)
	require.NoError(t, err)
	assert.True(t, first, "the first claim deletes the row")
	assert.False(t, parkedRequestExists(t, pr.ID))

	second, err := database.ClaimParkedRequest(context.Background(), nil, pr.ID)
	require.NoError(t, err, "a claim of a row that is gone is not an error")
	assert.False(t, second, "and it must not report a win: this is what keeps a link from running twice")

	gone, err := database.GetParkedRequestByEndpointAndHandleHash(context.Background(), nil, pr.Endpoint, pr.HandleHash, now)
	require.NoError(t, err)
	assert.Nil(t, gone)

	unknown, err := database.ClaimParkedRequest(context.Background(), nil, pr.ID+1_000_000)
	require.NoError(t, err)
	assert.False(t, unknown)
}

func TestParkedRequest_AClaimOnlyTouchesItsOwnRow(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Microsecond)
	mine := createTestParkedRequest(t, parkedrequest.EndpointAuthorize, now, time.Hour)
	theirs := createTestParkedRequest(t, parkedrequest.EndpointLogout, now, time.Hour)

	won, err := database.ClaimParkedRequest(context.Background(), nil, mine.ID)
	require.NoError(t, err)
	require.True(t, won)

	assert.True(t, parkedRequestExists(t, theirs.ID), "another request's row must survive the claim")
	stillThere, err := database.GetParkedRequestByEndpointAndHandleHash(context.Background(), nil, theirs.Endpoint, theirs.HandleHash, now)
	require.NoError(t, err)
	assert.NotNil(t, stillThere)
}

// The sweep reaps on expires_at alone, across every endpoint, and removes only what is expired.
// It is what stops the table growing, so the boundary and the survivors are asserted, not just
// that something went.
func TestParkedRequest_TheSweepRemovesExpiredRowsAcrossEndpointsAndNothingElse(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Microsecond)
	expiredAuthorize := createTestParkedRequest(t, parkedrequest.EndpointAuthorize, now, -time.Minute)
	expiredLogout := createTestParkedRequest(t, parkedrequest.EndpointLogout, now, -time.Minute)
	atTheBoundary := createTestParkedRequest(t, parkedrequest.EndpointAuthorize, now, 0)
	liveAuthorize := createTestParkedRequest(t, parkedrequest.EndpointAuthorize, now, time.Hour)
	liveLogout := createTestParkedRequest(t, parkedrequest.EndpointLogout, now, time.Hour)

	require.NoError(t, database.DeleteExpiredParkedRequests(context.Background(), nil, now))

	assert.False(t, parkedRequestExists(t, expiredAuthorize.ID), "an expired authorize row is swept")
	assert.False(t, parkedRequestExists(t, expiredLogout.ID), "an expired logout row is swept")
	assert.True(t, parkedRequestExists(t, atTheBoundary.ID),
		"a row whose deadline is the sweep's cutoff is kept: the read already refuses it, and the next sweep has it")
	assert.True(t, parkedRequestExists(t, liveAuthorize.ID), "a live authorize row is never swept")
	assert.True(t, parkedRequestExists(t, liveLogout.ID), "a live logout row is never swept")

	require.NoError(t, database.DeleteExpiredParkedRequests(context.Background(), nil, now.Add(time.Microsecond)))
	assert.False(t, parkedRequestExists(t, atTheBoundary.ID))
	assert.True(t, parkedRequestExists(t, liveAuthorize.ID))
	assert.True(t, parkedRequestExists(t, liveLogout.ID))

	// Sweeping nothing is not an error.
	require.NoError(t, database.DeleteExpiredParkedRequests(context.Background(), nil, now))
}

// The methods run on the transaction they are handed. A request parked and a request claimed
// inside a transaction that rolls back leave the table as it was, which is what makes the
// consuming pair's transaction mean something: a claim that did not commit was not a claim.
func TestParkedRequest_MethodsEnlistInTheCallersTransaction(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Microsecond)

	t.Run("a rolled back create leaves no row", func(t *testing.T) {
		tx, err := database.BeginTransaction(context.Background())
		require.NoError(t, err)
		// A failing assertion must not leave the transaction open: SQLite has one connection, and
		// every later test in the tier would wait for it.
		defer func() { _ = database.RollbackTransaction(context.Background(), tx) }()
		pr := newParkedRequest(parkedrequest.EndpointAuthorize, now, time.Hour)
		require.NoError(t, database.CreateParkedRequest(context.Background(), tx, pr))
		require.NoError(t, database.RollbackTransaction(context.Background(), tx))

		assert.False(t, parkedRequestExists(t, pr.ID))
		loaded, err := database.GetParkedRequestByEndpointAndHandleHash(context.Background(), nil, pr.Endpoint, pr.HandleHash, now)
		require.NoError(t, err)
		assert.Nil(t, loaded)
	})

	t.Run("a rolled back claim leaves the request consumable", func(t *testing.T) {
		pr := createTestParkedRequest(t, parkedrequest.EndpointAuthorize, now, time.Hour)

		tx, err := database.BeginTransaction(context.Background())
		require.NoError(t, err)
		defer func() { _ = database.RollbackTransaction(context.Background(), tx) }()
		won, err := database.ClaimParkedRequest(context.Background(), tx, pr.ID)
		require.NoError(t, err)
		require.True(t, won)
		require.NoError(t, database.RollbackTransaction(context.Background(), tx))

		assert.True(t, parkedRequestExists(t, pr.ID))
		again, err := database.ClaimParkedRequest(context.Background(), nil, pr.ID)
		require.NoError(t, err)
		assert.True(t, again, "the rolled back claim never happened, so the next consumer still wins")
	})

	t.Run("a committed claim is gone for good", func(t *testing.T) {
		pr := createTestParkedRequest(t, parkedrequest.EndpointAuthorize, now, time.Hour)

		tx, err := database.BeginTransaction(context.Background())
		require.NoError(t, err)
		defer func() { _ = database.RollbackTransaction(context.Background(), tx) }()
		won, err := database.ClaimParkedRequest(context.Background(), tx, pr.ID)
		require.NoError(t, err)
		require.True(t, won)
		require.NoError(t, database.CommitTransaction(context.Background(), tx))

		assert.False(t, parkedRequestExists(t, pr.ID))
	})
}

// Two overlapping consumers of one handle: exactly one winner, one refusal.
//
// On MySQL and PostgreSQL, both consumers read the row; the first claim holds the DELETE's row
// lock, the second waits on it, and when the first commits the second's DELETE finds no row to
// remove and is told so. On SQL Server, GetParkedRequestByEndpointAndHandleHash takes the row with
// WITH (UPDLOCK, ROWLOCK), so the second consumer's read waits BEFORE the first has deleted
// anything; once the first deletes and commits, the second reads nothing and so claims nothing
// (#890). Skipped on SQLite, whose single connection cannot hold two consumers open at once, so the
// interleaving can never occur there; the sequential case above is the arbiter it exercises.
func TestParkedRequest_TwoOverlappingConsumersHaveExactlyOneWinner(t *testing.T) {
	if dbType() == data.SQLite {
		t.Skip("SQLite has one connection, so two consumers cannot both hold a read open; the sequential case covers it")
	}
	other := secondDatabase(t) // before anything is held: see secondDatabase for why

	now := time.Now().UTC().Truncate(time.Microsecond)
	pr := createTestParkedRequest(t, parkedrequest.EndpointAuthorize, now, time.Hour)

	first, err := database.BeginTransaction(context.Background())
	require.NoError(t, err, "opening the first consumer's transaction")
	var second *sql.Tx
	defer func() {
		// Release first before rolling back second: when a fatal assertion fires while second's
		// query is blocked behind first, RollbackTransaction on second waits for that in-flight
		// query, so rolling back second first would hang before first ever released its lock.
		_ = database.RollbackTransaction(context.Background(), first)
		if second != nil {
			_ = other.RollbackTransaction(context.Background(), second)
		}
	}()
	second, err = other.BeginTransaction(context.Background())
	require.NoError(t, err, "opening the second consumer's transaction")

	readByFirst, err := database.GetParkedRequestByEndpointAndHandleHash(context.Background(), first, pr.Endpoint, pr.HandleHash, now)
	require.NoError(t, err)
	require.NotNil(t, readByFirst, "the first consumer reads the request")

	if dbType() == data.MSSQL {
		// On SQL Server the read itself takes the row with WITH (UPDLOCK, ROWLOCK). The second
		// consumer's read must wait behind the first BEFORE the first has deleted anything: a read
		// started after the delete would wait behind the delete's own lock on a plain read too.
		type readOutcome struct {
			found *record.ParkedRequest
			err   error
		}
		waiting := goBlocked(t, "the second consumer's read", first, func(reached func()) readOutcome {
			reached()
			found, readErr := other.GetParkedRequestByEndpointAndHandleHash(context.Background(), second, pr.Endpoint, pr.HandleHash, now)
			return readOutcome{found: found, err: readErr}
		})
		waiting.requireBlocked(t)
		waiting.requireStillWaiting(t)

		won, claimErr := database.ClaimParkedRequest(context.Background(), first, readByFirst.ID)
		require.NoError(t, claimErr)
		require.True(t, won, "the first claim deletes the row")
		require.NoError(t, database.CommitTransaction(context.Background(), first), "committing the winner")

		outcome := waiting.await(t)
		require.NoError(t, outcome.err, "the loser waits at its read for the winner and finds nothing; it is not a deadlock or a fault")
		assert.Nil(t, outcome.found, "after the winner commits, the second consumer reads nothing and so claims nothing")

		require.NoError(t, other.CommitTransaction(context.Background(), second), "committing the loser")
		assert.False(t, parkedRequestExists(t, pr.ID))
		return
	}

	// MySQL and PostgreSQL: both read the row while it is there, and the DELETE's row lock
	// serialises the claim.
	readBySecond, err := other.GetParkedRequestByEndpointAndHandleHash(context.Background(), second, pr.Endpoint, pr.HandleHash, now)
	require.NoError(t, err)
	require.NotNil(t, readBySecond, "the second consumer read it too, before the first claimed it")

	// The first claims and holds the row's lock until it commits.
	won, err := database.ClaimParkedRequest(context.Background(), first, readByFirst.ID)
	require.NoError(t, err)
	require.True(t, won, "the first claim deletes the row")

	type claimOutcome struct {
		won bool
		err error
	}
	waiting := goBlocked(t, "the second consumer's claim", first, func(reached func()) claimOutcome {
		reached()
		claimed, claimErr := other.ClaimParkedRequest(context.Background(), second, readBySecond.ID)
		return claimOutcome{won: claimed, err: claimErr}
	})
	waiting.requireBlocked(t)
	waiting.requireStillWaiting(t)
	require.NoError(t, database.CommitTransaction(context.Background(), first), "committing the winner")

	outcome := waiting.await(t)
	require.NoError(t, outcome.err, "the loser waits for the winner and is told it lost; it is not a deadlock or a fault")
	assert.False(t, outcome.won, "the second claim must find the row gone: one link, one execution")

	// The loser ends its transaction as Consume does, by committing: it found nothing to act on and
	// returns nil.
	require.NoError(t, other.CommitTransaction(context.Background(), second), "committing the loser")
	assert.False(t, parkedRequestExists(t, pr.ID))
}

// countingParkedRequestConsuming wraps a data.Database at the parkedrequest.Consuming seam and
// counts how many times RunInTransaction invokes its body for one Consume call. Each call gets its
// own wrapper, so a deadlock rerun that resolved (err == nil, attempts > 1) stays separate from a
// failed call (err != nil).
type countingParkedRequestConsuming struct {
	data.Database
	attempts atomic.Int64
}

func (c *countingParkedRequestConsuming) RunInTransaction(ctx context.Context, fn func(tx *sql.Tx) error) error {
	return c.Database.RunInTransaction(ctx, func(tx *sql.Tx) error {
		c.attempts.Add(1)
		return fn(tx)
	})
}

const (
	// concurrentParkedConsumers is a connection pool's worth of consumers released at once on one
	// parked handle (#890).
	concurrentParkedConsumers = 20
	// concurrentParkedRounds runs enough rounds per endpoint (20 concurrent consumers each, 30
	// rounds across both endpoints) that a plain read on SQL Server fails reliably while the fixed
	// locking read stays short across every engine, including under RCSI.
	concurrentParkedRounds = 15
)

// Many concurrent consumers of one parked handle, for each endpoint, over many rounds (#890):
// exactly one consumer gets the parked form back, every other is refused, no call errors, and no
// consumer's transaction body runs more than once. That last requirement holds the claim to the
// stronger guarantee of SQL Server's locking read: a deadlock that RunInTransaction resolved by
// rerunning still fails the test.
func TestParkedRequest_ConcurrentConsumersHaveExactlyOneWinner(t *testing.T) {
	runConcurrentParkedRequestConsumers(t, database)
}

// TestParkedRequest_ConcurrentConsumersHaveExactlyOneWinner_RCSI is the same concurrent claim on a
// SQL Server database with READ_COMMITTED_SNAPSHOT on. It skips on the other three engines.
// Stays serial because it uses the package-level rcsiDatabase fixture; takes ~0.7 s on SQL Server
// for 30 rounds of 20 concurrent consumers under RCSI row versioning.
func TestParkedRequest_ConcurrentConsumersHaveExactlyOneWinner_RCSI(t *testing.T) {
	runConcurrentParkedRequestConsumers(t, rcsiDatabase(t).primary)
}

func runConcurrentParkedRequestConsumers(t *testing.T, db data.Database) {
	t.Helper()
	ctx := context.Background()

	for _, endpoint := range []parkedrequest.Endpoint{parkedrequest.EndpointAuthorize, parkedrequest.EndpointLogout} {
		t.Run(string(endpoint), func(t *testing.T) {
			var resolvedReruns int64
			var failedCalls int
			var firstErr error

			for round := 0; round < concurrentParkedRounds; round++ {
				form := url.Values{
					"client_id": {"client-" + fake.UUID()},
					"state":     {fmt.Sprintf("%s-%d", endpoint, round)},
				}
				handle, err := parkedrequest.Park(ctx, db, endpoint, form)
				require.NoError(t, err, "round %d: parking request", round)

				type outcome struct {
					form     url.Values
					found    bool
					err      error
					attempts int64
				}
				outcomes := make([]outcome, concurrentParkedConsumers)
				gate := make(chan struct{})
				var wg sync.WaitGroup
				for i := 0; i < concurrentParkedConsumers; i++ {
					wg.Add(1)
					go func() {
						defer wg.Done()
						consuming := &countingParkedRequestConsuming{Database: db}
						<-gate
						got, found, consumeErr := parkedrequest.Consume(ctx, consuming, endpoint, handle)
						outcomes[i] = outcome{
							form:     got,
							found:    found,
							err:      consumeErr,
							attempts: consuming.attempts.Load(),
						}
					}()
				}
				close(gate)
				wg.Wait()

				winners := 0
				for _, o := range outcomes {
					assert.GreaterOrEqual(t, o.attempts, int64(1), "round %d: Consume must enter RunInTransaction", round)
					if o.err != nil {
						failedCalls++
						if firstErr == nil {
							firstErr = o.err
						}
						continue
					}
					if o.attempts > 1 {
						resolvedReruns += o.attempts - 1
					}
					if o.found {
						winners++
						assert.Equal(t, form, o.form, "round %d: the winner must receive the parked form", round)
					} else {
						assert.Nil(t, o.form, "round %d: a refused consumer must receive no form", round)
					}
				}
				assert.Equal(t, 1, winners, "round %d: exactly one consumer must win", round)
			}

			assert.Zero(t, failedCalls,
				"no consumer may fail (failed calls=%d, reruns that resolved=%d, first error=%v)",
				failedCalls, resolvedReruns, firstErr)
			assert.Zero(t, resolvedReruns,
				"no consumer's transaction body may rerun (reruns that resolved=%d, failed calls=%d)",
				resolvedReruns, failedCalls)
		})
	}
}

// The two operations the handlers call, on the real engines: what Park writes Consume reads back
// byte for byte, once, and only for the endpoint that parked it. A wrong-endpoint Consume refuses
// the handle without touching the row, so the owning endpoint can still consume it.
func TestParkedRequest_ParkThenConsumeOnTheRealDatabase(t *testing.T) {
	ctx := context.Background()

	for _, tc := range []struct {
		name  string
		owner parkedrequest.Endpoint
		other parkedrequest.Endpoint
	}{
		{"authorize", parkedrequest.EndpointAuthorize, parkedrequest.EndpointLogout},
		{"logout", parkedrequest.EndpointLogout, parkedrequest.EndpointAuthorize},
	} {
		t.Run(tc.name, func(t *testing.T) {
			form := url.Values{
				"client_id": {"c"},
				"state":     {"one", "a & b = c ; d % e + f", "é€😀"},
				"nonce":     {""},
			}

			handle, err := parkedrequest.Park(ctx, database, tc.owner, form)
			require.NoError(t, err)
			require.True(t, parkedrequest.IsWellFormedHandle(handle))

			wrong, found, err := parkedrequest.Consume(ctx, database, tc.other, handle)
			require.NoError(t, err)
			assert.False(t, found, "a handle parked for %s must not be consumed by %s", tc.owner, tc.other)
			assert.Nil(t, wrong)

			got, found, err := parkedrequest.Consume(ctx, database, tc.owner, handle)
			require.NoError(t, err)
			require.True(t, found, "the wrong-endpoint attempt must leave the row consumable by %s", tc.owner)
			assert.Equal(t, form, got)

			again, found, err := parkedrequest.Consume(ctx, database, tc.owner, handle)
			require.NoError(t, err)
			assert.False(t, found, "a handle is single use")
			assert.Nil(t, again)
		})
	}
}

func TestParkedRequest_ConsumeRefusesAnExpiredAndAnUnknownHandle(t *testing.T) {
	ctx := context.Background()

	// A request that expired a second ago, written straight through the data layer because Park
	// only writes live ones. The row is still in the table: the sweep has not run. Well formed, or
	// Consume would refuse it before reading, and random, so the case can run twice on one database.
	handle := wellFormedHandle()
	require.NoError(t, database.CreateParkedRequest(ctx, nil, &record.ParkedRequest{
		Endpoint:    string(parkedrequest.EndpointAuthorize),
		HandleHash:  sha256Hex(handle),
		RequestForm: "client_id=c",
		ExpiresAt:   time.Now().UTC().Add(-time.Second),
	}))

	form, found, err := parkedrequest.Consume(ctx, database, parkedrequest.EndpointAuthorize, handle)
	require.NoError(t, err)
	assert.False(t, found, "an expired request is refused before the sweep reaches it")
	assert.Nil(t, form)

	form, found, err = parkedrequest.Consume(ctx, database, parkedrequest.EndpointAuthorize, wellFormedHandle())
	require.NoError(t, err)
	assert.False(t, found, "an unknown handle is the same refusal")
	assert.Nil(t, form)
}

// wellFormedHandle is a handle parkedrequest accepts that nothing has parked: 42 letters and
// a last character whose two spare bits are zero.
func wellFormedHandle() string {
	return fake.LetterN(42) + "A"
}

// A merged form past MySQL's TEXT ceiling takes the whole trip: parked, stored, read and parsed.
func TestParkedRequest_AFormPast64KiBTakesTheWholeTrip(t *testing.T) {
	ctx := context.Background()
	form := url.Values{
		"client_id":     {"c"},
		"id_token_hint": {strings.Repeat("h", 40000)},
		"acr_values":    {strings.Repeat("a", 30000)},
	}
	require.Greater(t, len(form.Encode()), 65535)

	handle, err := parkedrequest.Park(ctx, database, parkedrequest.EndpointAuthorize, form)
	require.NoError(t, err)

	got, found, err := parkedrequest.Consume(ctx, database, parkedrequest.EndpointAuthorize, handle)
	require.NoError(t, err)
	require.True(t, found)
	assert.Equal(t, form, got)
}
