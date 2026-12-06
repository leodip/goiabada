package parkedrequest

import (
	"context"
	"database/sql"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/hashutil"
)

var tx = &sql.Tx{}

// parkedRow is what the database hands back for a handle: a row for endpoint whose hash is the
// handle's digest, holding form.
func parkedRow(id int64, endpoint Endpoint, handle string, form url.Values) *record.ParkedRequest {
	return &record.ParkedRequest{
		ID:          id,
		Endpoint:    string(endpoint),
		HandleHash:  hashutil.HashString(handle),
		RequestForm: form.Encode(),
		ExpiresAt:   time.Now().UTC().Add(Lifetime),
	}
}

// The handle is the whole of what makes a parked request single use and unguessable, so its shape
// is pinned: 256 bits, in an alphabet a URL carries unescaped, and never repeated.
func TestPark_IssuesAHandleThatIsFortyThreeUnpaddedURLSafeCharacters(t *testing.T) {
	db := datamocks.NewDatabase(t)
	db.On("CreateParkedRequest", mock.Anything, (*sql.Tx)(nil), mock.Anything).Return(nil).Times(3)

	seen := map[string]bool{}
	for i := 0; i < 3; i++ {
		handle, err := Park(context.Background(), db, EndpointAuthorize, url.Values{"client_id": {"c"}})
		require.NoError(t, err)

		assert.Len(t, handle, 43, "32 bytes, base64 without padding")
		assert.True(t, IsWellFormedHandle(handle))
		assert.Equal(t, handle, url.QueryEscape(handle), "nothing in it needs escaping in a URL")
		assert.False(t, seen[handle], "two parked requests never share a handle")
		seen[handle] = true
	}
}

// Only the digest is stored, along with the endpoint that issued the handle, so a reader of the
// table (a backup, a slow query log, a support export) holds nothing a browser could present.
func TestPark_StoresTheEndpointDigestAndNeverTheHandle(t *testing.T) {
	for _, endpoint := range []Endpoint{EndpointAuthorize, EndpointLogout} {
		t.Run(string(endpoint), func(t *testing.T) {
			db := datamocks.NewDatabase(t)
			var stored *record.ParkedRequest
			db.On("CreateParkedRequest", mock.Anything, (*sql.Tx)(nil), mock.Anything).
				Run(func(args mock.Arguments) { stored = args.Get(2).(*record.ParkedRequest) }).Return(nil).Once()

			before := time.Now().UTC()
			handle, err := Park(context.Background(), db, endpoint, url.Values{"client_id": {"c"}})
			require.NoError(t, err)
			after := time.Now().UTC()

			require.NotNil(t, stored)
			assert.Equal(t, string(endpoint), stored.Endpoint)
			assert.Equal(t, hashutil.HashString(handle), stored.HandleHash)
			assert.NotContains(t, stored.HandleHash, handle)
			assert.Empty(t, stored.Handle, "the plaintext has a field for the caller and never reaches the row")
			assert.NotContains(t, stored.RequestForm, handle)

			// Decision 6 rule 3 (#872): Park is a package-level function reading time.Now().UTC(),
			// so allow a 1-minute tolerance for wall-clock steps either side.
			assert.False(t, stored.ExpiresAt.Before(before.Add(Lifetime-time.Minute)), "it lives five minutes")
			assert.False(t, stored.ExpiresAt.After(after.Add(Lifetime+time.Minute)))
			assert.Equal(t, 5*time.Minute, Lifetime)
			assert.Equal(t, time.UTC, stored.ExpiresAt.Location())
		})
	}
}

// The parked form is the request's parameters, every copy of each and the order of copies, so the
// GET reads what the POST received.
func TestPark_TheFormIsStoredEncodedAndKeepsEveryCopy(t *testing.T) {
	db := datamocks.NewDatabase(t)
	var stored *record.ParkedRequest
	db.On("CreateParkedRequest", mock.Anything, (*sql.Tx)(nil), mock.Anything).
		Run(func(args mock.Arguments) { stored = args.Get(2).(*record.ParkedRequest) }).Return(nil).Once()

	form := url.Values{
		"client_id": {"c"},
		"state":     {"first", "second"},
		"scope":     {"openid profile"},
		"nonce":     {"a&b=c;d%e+f"},
	}
	_, err := Park(context.Background(), db, EndpointAuthorize, form)
	require.NoError(t, err)

	parsed, err := url.ParseQuery(stored.RequestForm)
	require.NoError(t, err)
	assert.Equal(t, form, parsed)
}

func TestPark_RefusesAnEmptyEndpointWithoutWriting(t *testing.T) {
	db := datamocks.NewDatabase(t)

	handle, err := Park(context.Background(), db, "", url.Values{"client_id": {"c"}})
	require.Error(t, err)
	assert.Empty(t, handle)
}

func TestPark_AFailedInsertIsAnErrorAndNoHandle(t *testing.T) {
	db := datamocks.NewDatabase(t)
	db.On("CreateParkedRequest", mock.Anything, mock.Anything, mock.Anything).Return(errors.New("disk full")).Once()

	handle, err := Park(context.Background(), db, EndpointAuthorize, url.Values{"client_id": {"c"}})
	require.Error(t, err)
	assert.Empty(t, handle, "a handle for a row that was never written would be a link to nothing")
}

func TestIsWellFormedHandle(t *testing.T) {
	valid := strings.Repeat("A", 43)
	assert.True(t, IsWellFormedHandle(valid))
	assert.True(t, IsWellFormedHandle(strings.Repeat("-", 42)+"A"), "the URL-safe alphabet includes - and _")
	assert.True(t, IsWellFormedHandle(strings.Repeat("_", 42)+"A"))

	cases := map[string]string{
		"empty":                 "",
		"one short":             strings.Repeat("A", 42),
		"one long":              strings.Repeat("A", 44),
		"padded":                strings.Repeat("A", 42) + "=",
		"the standard alphabet": strings.Repeat("A", 42) + "+",
		"a slash":               strings.Repeat("A", 42) + "/",
		"a space":               strings.Repeat("A", 42) + " ",
		"an escape":             strings.Repeat("A", 40) + "%41A",
		"non-ASCII":             strings.Repeat("A", 42) + "é",
		// A last character whose low bits are not zero encodes 256 bits plus two more, so the
		// string decodes to a value Park never issued. Strict decoding refuses it.
		"nonzero trailing bits": strings.Repeat("A", 42) + "B",
		"oversized":             strings.Repeat("A", 4096),
	}
	for name, handle := range cases {
		t.Run(name, func(t *testing.T) {
			assert.False(t, IsWellFormedHandle(handle))
		})
	}
}

func TestConsume_RefusesAnEmptyEndpointWithoutReading(t *testing.T) {
	db := datamocks.NewDatabase(t)

	form, found, err := Consume(context.Background(), db, "", strings.Repeat("A", 43))
	require.Error(t, err)
	assert.False(t, found)
	assert.Nil(t, form)
}

// A handle that cannot have been issued costs the database nothing: the strict mock fails the case
// on any statement or transaction.
func TestConsume_AMalformedHandleReadsNothing(t *testing.T) {
	db := datamocks.NewDatabase(t)

	for _, handle := range []string{"", "short", strings.Repeat("A", 44), strings.Repeat("A", 42) + "B"} {
		form, found, err := Consume(context.Background(), db, EndpointAuthorize, handle)
		require.NoError(t, err)
		assert.False(t, found)
		assert.Nil(t, form)
	}
}

func TestConsume_TheWinnerGetsTheFormAndTheRowIsClaimedByItsID(t *testing.T) {
	for _, endpoint := range []Endpoint{EndpointAuthorize, EndpointLogout} {
		t.Run(string(endpoint), func(t *testing.T) {
			handle := strings.Repeat("A", 43)
			form := url.Values{"client_id": {"c"}, "state": {"one", "two"}, "nonce": {"a&b=c;d%e+f"}}

			db := datamocks.NewDatabase(t)
			var edges []string
			datamocks.ExpectRunInTransaction(db, tx, func(edge string) { edges = append(edges, edge) })
			db.On("GetParkedRequestByEndpointAndHandleHash", mock.Anything, tx, string(endpoint), hashutil.HashString(handle), mock.Anything).
				Run(func(mock.Arguments) { edges = append(edges, "read") }).
				Return(parkedRow(41, endpoint, handle, form), nil).Once()
			db.On("ClaimParkedRequest", mock.Anything, tx, int64(41)).
				Run(func(mock.Arguments) { edges = append(edges, "claim") }).
				Return(true, nil).Once()

			got, found, err := Consume(context.Background(), db, endpoint, handle)
			require.NoError(t, err)
			require.True(t, found)
			assert.Equal(t, form, got)
			assert.Equal(t, []string{"begin", "read", "claim", "commit"}, edges, "the read and the claim are one transaction")
		})
	}
}

func TestConsume_TheReadIsHandedTheCurrentTimeAsItsExpiryPredicate(t *testing.T) {
	handle := strings.Repeat("A", 43)
	db := datamocks.NewDatabase(t)
	datamocks.ExpectRunInTransaction(db, tx)

	var passed time.Time
	db.On("GetParkedRequestByEndpointAndHandleHash", mock.Anything, tx, string(EndpointAuthorize), mock.Anything, mock.Anything).
		Run(func(args mock.Arguments) { passed = args.Get(4).(time.Time) }).Return(nil, nil).Once()

	before := time.Now().UTC()
	_, _, err := Consume(context.Background(), db, EndpointAuthorize, handle)
	require.NoError(t, err)
	after := time.Now().UTC()

	// Decision 6 rule 3 (#872): Consume is a package-level function reading time.Now().UTC(),
	// so allow a 1-minute tolerance for wall-clock steps either side.
	assert.False(t, passed.Before(before.Add(-time.Minute)))
	assert.False(t, passed.After(after.Add(time.Minute)))
	assert.Equal(t, time.UTC, passed.Location())
}

// Unknown, wrong endpoint, expired and consumed are one answer here: the engine's endpoint and
// expiry predicates make another endpoint's or an expired row read as nothing, and a consumed row
// is gone.
func TestConsume_NothingToReadIsAnswerFalseWithoutClaiming(t *testing.T) {
	handle := strings.Repeat("A", 43)
	db := datamocks.NewDatabase(t)
	datamocks.ExpectRunInTransaction(db, tx)
	db.On("GetParkedRequestByEndpointAndHandleHash", mock.Anything, tx, string(EndpointLogout), hashutil.HashString(handle), mock.Anything).
		Return(nil, nil).Once()

	form, found, err := Consume(context.Background(), db, EndpointLogout, handle)
	require.NoError(t, err)
	assert.False(t, found)
	assert.Nil(t, form)
	db.AssertNotCalled(t, "ClaimParkedRequest", mock.Anything, mock.Anything, mock.Anything)
}

// The second of two overlapping consumers read the row before the first deleted it, so its claim
// removes nothing. It must not act on what it read: this is what keeps two GETs of one link from
// both running the endpoint.
func TestConsume_ALostClaimIsAnswerFalseAndTheFormIsNotReturned(t *testing.T) {
	handle := strings.Repeat("A", 43)
	db := datamocks.NewDatabase(t)
	datamocks.ExpectRunInTransaction(db, tx)
	db.On("GetParkedRequestByEndpointAndHandleHash", mock.Anything, tx, string(EndpointAuthorize), mock.Anything, mock.Anything).
		Return(parkedRow(41, EndpointAuthorize, handle, url.Values{"client_id": {"c"}}), nil).Once()
	db.On("ClaimParkedRequest", mock.Anything, tx, int64(41)).Return(false, nil).Once()

	form, found, err := Consume(context.Background(), db, EndpointAuthorize, handle)
	require.NoError(t, err)
	assert.False(t, found)
	assert.Nil(t, form, "what the loser read is not handed out")
}

func TestConsume_AFailedReadIsAnErrorAndNotARefusal(t *testing.T) {
	handle := strings.Repeat("A", 43)
	db := datamocks.NewDatabase(t)
	stub := datamocks.ExpectRunInTransaction(db, tx)
	db.On("GetParkedRequestByEndpointAndHandleHash", mock.Anything, tx, string(EndpointAuthorize), mock.Anything, mock.Anything).
		Return(nil, errors.New("connection reset")).Once()

	_, found, err := Consume(context.Background(), db, EndpointAuthorize, handle)
	require.Error(t, err, "a database fault must not read as a handle that was never good")
	assert.False(t, found)
	assert.Error(t, stub.BodyErr, "and it rolls the transaction back")
}

func TestConsume_AFailedClaimIsAnErrorAndRollsBack(t *testing.T) {
	handle := strings.Repeat("A", 43)
	db := datamocks.NewDatabase(t)
	stub := datamocks.ExpectRunInTransaction(db, tx)
	db.On("GetParkedRequestByEndpointAndHandleHash", mock.Anything, tx, string(EndpointAuthorize), mock.Anything, mock.Anything).
		Return(parkedRow(41, EndpointAuthorize, handle, url.Values{"client_id": {"c"}}), nil).Once()
	db.On("ClaimParkedRequest", mock.Anything, tx, int64(41)).Return(false, errors.New("connection reset")).Once()

	_, found, err := Consume(context.Background(), db, EndpointAuthorize, handle)
	require.Error(t, err)
	assert.False(t, found)
	assert.Error(t, stub.BodyErr)
}

func TestConsume_ACommitTheEngineRefusesIsAnErrorAndNoForm(t *testing.T) {
	handle := strings.Repeat("A", 43)
	db := datamocks.NewDatabase(t)
	datamocks.ExpectRunInTransactionThenFail(db, tx, errors.New("commit refused"))
	db.On("GetParkedRequestByEndpointAndHandleHash", mock.Anything, tx, string(EndpointAuthorize), mock.Anything, mock.Anything).
		Return(parkedRow(41, EndpointAuthorize, handle, url.Values{"client_id": {"c"}}), nil).Once()
	db.On("ClaimParkedRequest", mock.Anything, tx, int64(41)).Return(true, nil).Once()

	form, found, err := Consume(context.Background(), db, EndpointAuthorize, handle)
	require.Error(t, err, "a claim that did not commit was not a claim")
	assert.False(t, found)
	assert.Nil(t, form)
}

// A body rerun after a deadlock starts from what the database holds now: what the aborted attempt
// found and claimed never committed, so the winner of the second attempt is the one reported.
func TestConsume_ARerunAfterADeadlockStartsFromWhatTheDatabaseHoldsNow(t *testing.T) {
	handle := strings.Repeat("A", 43)
	db := datamocks.NewDatabase(t)
	datamocks.ExpectRunInTransactionRerun(db, tx)
	db.On("GetParkedRequestByEndpointAndHandleHash", mock.Anything, tx, string(EndpointAuthorize), mock.Anything, mock.Anything).
		Return(parkedRow(41, EndpointAuthorize, handle, url.Values{"client_id": {"c"}}), nil).Once()
	db.On("ClaimParkedRequest", mock.Anything, tx, int64(41)).Return(true, nil).Once()
	// The second attempt finds the row gone: another consumer took it while this one was the
	// deadlock victim.
	db.On("GetParkedRequestByEndpointAndHandleHash", mock.Anything, tx, string(EndpointAuthorize), mock.Anything, mock.Anything).Return(nil, nil).Once()

	form, found, err := Consume(context.Background(), db, EndpointAuthorize, handle)
	require.NoError(t, err)
	assert.False(t, found, "the first attempt's claim was rolled back and does not count")
	assert.Nil(t, form)
}

// A row that does not parse was changed outside this package. It has been claimed, so it is gone
// and the handle is refused like any other with nothing behind it, and the browser is not left
// repeating a 500.
func TestConsume_ARowThatDoesNotParseIsClaimedAndRefused(t *testing.T) {
	handle := strings.Repeat("A", 43)
	corrupt := &record.ParkedRequest{ID: 41, Endpoint: string(EndpointAuthorize), HandleHash: hashutil.HashString(handle), RequestForm: "client_id=%zz"}

	db := datamocks.NewDatabase(t)
	datamocks.ExpectRunInTransaction(db, tx)
	db.On("GetParkedRequestByEndpointAndHandleHash", mock.Anything, tx, string(EndpointAuthorize), mock.Anything, mock.Anything).Return(corrupt, nil).Once()
	db.On("ClaimParkedRequest", mock.Anything, tx, int64(41)).Return(true, nil).Once()

	form, found, err := Consume(context.Background(), db, EndpointAuthorize, handle)
	require.NoError(t, err)
	assert.False(t, found)
	assert.Nil(t, form)
}
